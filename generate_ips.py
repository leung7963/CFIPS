#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CFIPS 优选 IP 采集器（CIDR 扫描版 - ip.sb 地区校准）
==================================================
从 Cloudflare 官方 ips-v4 获取 CIDR → 生成 IP → HTTP 400 过滤 → 并发测速。
同时从 zip.cm.edu.kg/all.txt 拉取端口 443 的 IP。
地区信息以 ip.sb 查询结果为准，HK / JP / SG / KR / TW 优先抽取。
输出文件保持「一行一个 IP」格式。

用法：
  python generate_ips.py                    # 自动获取 CIDR + zip.cm
  python generate_ips.py --cidr 104.26.0.0/20
  python generate_ips.py --no-zip-cm        # 仅用 CIDR
  python generate_ips.py --skip-geo         # 跳过 ip.sb 地区查询
"""

import os
import sys
import time
import random
import ipaddress
import socket
import logging
import argparse
import threading
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(category=InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler()]
)
logger = logging.getLogger(__name__)

# ===== 默认配置 =====
CLOUDFLARE_IPS_V4_URL = "https://www.cloudflare.com/ips-v4/"
FALLBACK_CIDRS = ["104.26.0.0/16"]
HTTP_TIMEOUT = 5
TCP_TIMEOUT = 3
MAX_WORKERS = 200
BATCH_SIZE = 500
BANDWIDTH_TEST_URLS = [
    "https://speed.cloudflare.com/__down?bytes={size}",
    "https://cp.cloudflare.com/__down?bytes={size}",
]
BANDWIDTH_TEST_SIZE = 5 * 1024 * 1024
BANDWIDTH_TIMEOUT = 15
LATENCY_FILTER_PCT = 30

# ===== zip.cm 源配置（仅提取 IP，不解析 location）=====
ZIP_CM_URL = "https://countrymerge.pages.dev/all.txt"

# ===== ip.sb 地理查询配置 =====
IP_SB_GEOIP_URL = "https://api.ip.sb/geoip/{ip}"
IP_SB_RATE_LIMIT = 5          # 免费层：100 请求/分钟 ≈ 5 请求/秒（硬上限）
IP_SB_MIN_INTERVAL = 1.0 / IP_SB_RATE_LIMIT  # 每次请求最小间隔 0.2s
# 优先地区：香港 / 日本 / 新加坡 / 韩国 / 台湾
PREFERRED_COUNTRY_CODES = {"HK", "JP", "SG", "KR", "TW"}
PREFERRED_LABEL = "/".join(sorted(PREFERRED_COUNTRY_CODES))  # 打印用: HK/JP/KR/SG/TW
MAX_GEO_LOOKUP = 1000         # ip.sb 单 IP 查询较慢，限制最多校准的候选数

# ===== 会话 =====
session = requests.Session()
session.headers.update({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
})
adapter = requests.adapters.HTTPAdapter(pool_connections=50, pool_maxsize=100, max_retries=2)
session.mount('http://', adapter)
session.mount('https://', adapter)

# 全局地区缓存 {ip: {"country_code": ..., "country": ..., "region": ..., "city": ...}}
geo_cache = {}

# ip.sb 速率限制器（全局）
_rate_lock = threading.Lock()
_last_request_time = 0.0


def _rate_limit_wait():
    """阻塞直到可以安全发起下一次 ip.sb 请求（保证全局 ≤ 5 req/s）。"""
    global _last_request_time
    with _rate_lock:
        now = time.monotonic()
        wait = _last_request_time + IP_SB_MIN_INTERVAL - now
        if wait > 0:
            time.sleep(wait)
            now = time.monotonic()
        _last_request_time = now


# ===== 动态获取 Cloudflare CIDR =====
def fetch_cloudflare_cidrs():
    try:
        resp = session.get(CLOUDFLARE_IPS_V4_URL, timeout=10, verify=False)
        resp.raise_for_status()
        cidrs = [line.strip() for line in resp.text.splitlines() if line.strip()]
        valid = []
        for c in cidrs:
            try:
                ipaddress.ip_network(c, strict=False)
                valid.append(c)
            except ValueError:
                logger.warning(f"  ⚠️ 跳过非法 CIDR: {c}")
        if valid:
            logger.info(f"✅ 从 Cloudflare 官方获取到 {len(valid)} 个 CIDR 段")
            return valid
    except Exception as e:
        logger.error(f"❌ 获取 Cloudflare CIDR 失败: {e}")
    logger.warning(f"⚠️ 回退到默认 CIDR: {FALLBACK_CIDRS}")
    return FALLBACK_CIDRS


# ===== 从 zip.cm 获取 443 端口 IP（仅 IP，忽略 location）=====
def fetch_ips_from_zip_cm(url=ZIP_CM_URL):
    ips = []
    try:
        resp = session.get(url, timeout=15, verify=False)
        resp.raise_for_status()
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith('#') or ':' not in line:
                continue
            ip_str, rest = line.split(':', 1)
            ip_str = ip_str.strip()
            port = rest.split('#')[0].strip()
            if port != '443':
                continue
            try:
                ipaddress.ip_address(ip_str)
            except ValueError:
                logger.warning(f"  ⚠️ 跳过非法 IP: {ip_str}")
                continue
            ips.append(ip_str)
        ips = list(dict.fromkeys(ips))
        logger.info(f"✅ 从 {url} 获取到 {len(ips)} 个端口 443 的 IP（地区将由 ip.sb 校准）")
    except Exception as e:
        logger.error(f"❌ 获取 {url} 失败: {e}")
    return ips


# ===== IP 生成 =====
def generate_ips_from_cidr(cidr, sample=0):
    net = ipaddress.ip_network(cidr, strict=False)
    all_hosts = [str(ip) for ip in net.hosts()]
    if sample > 0 and len(all_hosts) > sample:
        all_hosts = random.sample(all_hosts, sample)
        logger.info(f"  随机抽样 {sample} 个 IP（共 {net.num_addresses} 个）")
    return all_hosts


# ===== ip.sb 单 IP 查询（带缓存 + 限速）=====
def _query_ip_sb_single(ip):
    """查询单个 IP 的 ip.sb 地理信息，结果写入 geo_cache。"""
    if ip in geo_cache:
        return geo_cache[ip]

    _rate_limit_wait()
    url = IP_SB_GEOIP_URL.format(ip=ip)
    try:
        resp = session.get(url, timeout=10, verify=False)
        if resp.status_code == 200:
            data = resp.json()
            geo_cache[ip] = {
                "country_code": data.get("country_code", ""),
                "country": data.get("country", ""),
                "region": data.get("region", ""),
                "city": data.get("city", ""),
            }
        else:
            geo_cache[ip] = {"country_code": "", "country": "", "region": "", "city": ""}
    except Exception:
        geo_cache[ip] = {"country_code": "", "country": "", "region": "", "city": ""}
    return geo_cache[ip]


def batch_geo_lookup(ips, max_workers=20):
    """
    并发查询多个 IP 的 ip.sb 地理信息。
    速率由 _rate_limit_wait() 全局控制，保证 ≤ 5 请求/秒。
    已缓存的 IP 直接返回，不重复查询。
    """
    missing = [ip for ip in ips if ip not in geo_cache]
    if not missing:
        return {ip: geo_cache.get(ip, {}) for ip in ips}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(_query_ip_sb_single, ip): ip for ip in missing}
        for f in as_completed(futures):
            f.result()  # 异常已在函数内部处理

    return {ip: geo_cache.get(ip, {}) for ip in ips}


def geo_partition(ips):
    """
    将 IP 列表按 ip.sb 查询结果划分为优先池（HK/JP/SG/KR/TW）和普通池。
    如果候选数量超过 MAX_GEO_LOOKUP，只查询前 MAX_GEO_LOOKUP 个，其余归入普通池。
    """
    if not ips:
        return [], []

    to_query = ips[:MAX_GEO_LOOKUP]
    if len(ips) > MAX_GEO_LOOKUP:
        logger.info(f"  ℹ️ 候选 IP 超过 {MAX_GEO_LOOKUP}，仅对前 {MAX_GEO_LOOKUP} 个做 ip.sb 地区查询")

    geo_map = batch_geo_lookup(to_query)

    preferred = []
    others = []
    for ip in ips:
        g = geo_map.get(ip, {})
        cc = g.get("country_code", "").upper()
        if cc in PREFERRED_COUNTRY_CODES:
            preferred.append(ip)
        else:
            others.append(ip)

    logger.info(
        f"  🌍 ip.sb 地区校准：优先({PREFERRED_LABEL})={len(preferred)} | 其他={len(others)}"
    )
    return preferred, others


def _geo_brief(geo_map, ip):
    """返回形如 'US/California' 的简短地区描述（仅用于控制台打印）"""
    g = geo_map.get(ip, {})
    cc = g.get("country_code", "")
    region = g.get("region", "")
    country = g.get("country", "")
    if cc and region:
        return f"{cc}/{region}"
    if cc:
        return cc
    if country:
        return country
    return "未知"


# ===== 阶段 1：HTTP 状态码 400 过滤 =====
def check_http_400(ip):
    try:
        resp = session.request(
            "HEAD",
            f"http://{ip}:443/",
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
            verify=False,
        )
        if resp.status_code == 400:
            return True
    except Exception:
        pass
    return False


def filter_400_ips(ips, max_workers=MAX_WORKERS):
    valid = []
    total = len(ips)
    done = 0
    for i in range(0, total, BATCH_SIZE):
        batch = ips[i:i + BATCH_SIZE]
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(check_http_400, ip): ip for ip in batch}
            for f in as_completed(futures):
                done += 1
                ip = futures[f]
                try:
                    if f.result():
                        valid.append(ip)
                except:
                    pass
                if done % 1000 == 0:
                    logger.info(f"  HTTP 过滤进度: {done}/{total}（已找到 {len(valid)} 个 400 IP）")
    logger.info(f"✅ HTTP 400 过滤: {total} → {len(valid)} 个 IP")
    return valid


# ===== 阶段 2：TCP 连通性 + 延迟测试 =====
def tcp_ping(ip):
    min_delay = float('inf')
    for port in (443, 80):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(TCP_TIMEOUT)
                start = time.time()
                if s.connect_ex((ip, port)) == 0:
                    delay = round((time.time() - start) * 1000)
                    min_delay = min(min_delay, delay)
                    if delay < 200:
                        return True, delay
        except:
            continue
    return (True, min_delay) if min_delay != float('inf') else (False, 0)


def test_tcp_batch(ips, max_workers=MAX_WORKERS):
    available = []
    total = len(ips)
    done = 0
    for i in range(0, total, BATCH_SIZE):
        batch = ips[i:i + BATCH_SIZE]
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(tcp_ping, ip): ip for ip in batch}
            for f in as_completed(futures):
                done += 1
                ip = futures[f]
                try:
                    ok, delay = f.result()
                    if ok:
                        available.append((ip, delay))
                except:
                    pass
                if done % 1000 == 0:
                    logger.info(f"  TCP 测试进度: {done}/{total}（已找到 {len(available)} 个可用 IP）")
    logger.info(f"✅ TCP 测试: {total} → {len(available)} 个可用 IP")
    return available


# ===== 阶段 3：延迟筛选 =====
def latency_filter(ip_delay_list, percentage=LATENCY_FILTER_PCT):
    if not ip_delay_list:
        return []
    sorted_list = sorted(ip_delay_list, key=lambda x: x[1])
    keep = max(1, int(len(sorted_list) * percentage / 100))
    return sorted_list[:keep]


# ===== 阶段 4：带宽测试 =====
def test_bandwidth(ip):
    urls = [url.format(size=BANDWIDTH_TEST_SIZE) for url in BANDWIDTH_TEST_URLS]
    best_speed = 0
    for url in urls:
        for _ in range(3):
            try:
                start = time.time()
                resp = session.get(url, timeout=BANDWIDTH_TIMEOUT, stream=True, verify=False)
                if resp.status_code == 200:
                    data_size = 0
                    dl_start = time.time()
                    for chunk in resp.iter_content(chunk_size=8192):
                        if chunk:
                            data_size += len(chunk)
                            if time.time() - dl_start > 8 or data_size > BANDWIDTH_TEST_SIZE:
                                break
                    dl_time = time.time() - dl_start
                    if dl_time > 0 and data_size > 0:
                        speed = (data_size * 8) / (dl_time * 1_000_000)
                        best_speed = max(best_speed, speed)
                        if speed > 5:
                            return best_speed
            except:
                continue
    return best_speed


# ===== 综合评分 =====
def calculate_score(delay, bandwidth):
    if delay <= 50:    delay_score = 40
    elif delay <= 100: delay_score = 35
    elif delay <= 200: delay_score = 30
    elif delay <= 300: delay_score = 25
    else:              delay_score = max(0, 20 - (delay - 300) / 10)

    if bandwidth >= 50:  bw_score = 30
    elif bandwidth >= 20: bw_score = 25
    elif bandwidth >= 10: bw_score = 20
    elif bandwidth >= 5:  bw_score = 15
    else:                 bw_score = max(0, bandwidth * 3)

    base_score = 30
    return round(delay_score + bw_score + base_score, 1)


# ===== 保存结果 =====
def _save_results(collected, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    with open(os.path.join(output_dir, 'IPlist.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")
    with open(os.path.join(output_dir, 'IPlist-Pro.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")
    with open(os.path.join(output_dir, 'Ranking.txt'), 'w') as f:
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            f.write(f"[{i}/{len(collected)}] {ip} 延迟={delay}ms 带宽={bw:.2f}Mbps 评分={score}\n")
    with open(os.path.join(output_dir, 'generated_ips.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")


# ===== 按优先级抽取：优先池 → 普通池 =====
def pick_priority_batch(preferred_pool, other_pool, seen_ips, batch_size):
    batch = []
    taken = set()

    def take(pool):
        rem = [ip for ip in pool if ip not in seen_ips and ip not in taken]
        if not rem:
            return 0
        n = min(batch_size - len(batch), len(rem))
        if n <= 0:
            return 0
        picked = random.sample(rem, n)
        batch.extend(picked)
        taken.update(picked)
        return n

    n_pref = take(preferred_pool)
    n_other = take(other_pool)
    return batch, n_pref, n_other


# ===== 主程序 =====
def main():
    parser = argparse.ArgumentParser(description="CFIPS 优选 IP 采集器（ip.sb 地区校准）")
    parser.add_argument("--cidr", nargs="+", default=None,
                        help="手动指定 CIDR 段（不指定则自动从 cloudflare.com/ips-v4 获取）")
    parser.add_argument("--sample", type=int, default=0, help="从 CIDR 随机抽样 N 个 IP（0=全部）")
    parser.add_argument("--workers", type=int, default=MAX_WORKERS, help=f"并发线程数（默认 {MAX_WORKERS}）")
    parser.add_argument("--http-timeout", type=float, default=HTTP_TIMEOUT, help=f"HTTP 超时秒数（默认 {HTTP_TIMEOUT}）")
    parser.add_argument("--skip-bandwidth", action="store_true", help="跳过带宽测试")
    parser.add_argument("--output-dir", default=".", help="输出目录")
    parser.add_argument("--target-count", type=int, default=16, help="目标优选 IP 数量（默认 16）")
    parser.add_argument("--zip-cm-url", default=ZIP_CM_URL,
                        help=f"zip.cm IP 列表 URL（默认 {ZIP_CM_URL}）")
    parser.add_argument("--no-zip-cm", action="store_true",
                        help="禁用从 zip.cm.edu.kg/all.txt 获取 IP")
    parser.add_argument("--skip-geo", action="store_true",
                        help="跳过 ip.sb 地区查询（将不区分优先地区）")
    args = parser.parse_args()

    start = time.time()
    target = args.target_count
    max_workers = args.workers

    # ===== CIDR 来源 =====
    if args.cidr:
        cidrs = args.cidr
        logger.info(f"使用手动指定的 {len(cidrs)} 个 CIDR")
    else:
        cidrs = fetch_cloudflare_cidrs()

    # ===== 生成 CIDR IP 池 =====
    cidr_pool = []
    for cidr in cidrs:
        cidr_pool.extend(generate_ips_from_cidr(cidr, sample=args.sample))
    cidr_pool = list(dict.fromkeys(cidr_pool))

    # ===== 获取 zip.cm IP 池（仅 IP，不区分地区）=====
    zip_ips = []
    if not args.no_zip_cm:
        zip_ips = fetch_ips_from_zip_cm(args.zip_cm_url)

    # ===== 合并候选池，去重 =====
    all_candidates = list(dict.fromkeys(zip_ips + cidr_pool))
    if not all_candidates:
        logger.error("❌ 候选池为空，请检查 CIDR 或 zip.cm 源")
        sys.exit(1)

    logger.info(f"📦 总候选 IP（去重后）: {len(all_candidates)}")

    # ===== ip.sb 地区校准 → 划分优先池 / 普通池 =====
    preferred_pool, other_pool = [], []
    if args.skip_geo:
        logger.info("⏭️ 跳过 ip.sb 地区查询，所有 IP 归入普通池")
        other_pool = all_candidates
    else:
        logger.info(
            f"🌍 开始 ip.sb 地区校准（最多查询 {MAX_GEO_LOOKUP} 个 IP，"
            f"速率 ≤ {IP_SB_RATE_LIMIT} 请求/秒）..."
        )
        preferred_pool, other_pool = geo_partition(all_candidates)

    print("=" * 60)
    print("CFIPS 优选 IP 采集器（ip.sb 地区校准）")
    print(f"CIDR 来源: {'手动指定' if args.cidr else 'Cloudflare 官方 ips-v4'}")
    print(f"zip.cm 源: {'禁用' if args.no_zip_cm else args.zip_cm_url}")
    print(f"候选池: 优先({PREFERRED_LABEL})={len(preferred_pool)} | 其他={len(other_pool)}")
    print(f"抽取策略: 优先池 → 普通池（地区以 ip.sb 为准）")
    print(f"目标: 收集 {target} 个有延迟+带宽的 IP")
    print("=" * 60)

    round_num = 0
    collected = []
    seen_ips = set()
    cnt_pref = cnt_other = 0

    while len(collected) < target:
        round_num += 1
        pref_rem = len([ip for ip in preferred_pool if ip not in seen_ips])
        other_rem = len([ip for ip in other_pool if ip not in seen_ips])
        total_rem = pref_rem + other_rem
        if total_rem == 0:
            logger.error(f"❌ 候选池已测试完毕，仍差 {target - len(collected)} 个")
            break

        batch_size = min(max(target * 3, 50), total_rem)
        batch_ips, from_pref, from_other = pick_priority_batch(
            preferred_pool, other_pool, seen_ips, batch_size
        )
        if not batch_ips:
            logger.error(f"❌ 无法抽取更多 IP")
            break

        seen_ips.update(batch_ips)
        cnt_pref += from_pref
        cnt_other += from_other
        logger.info(
            f"\n🔄 第 {round_num} 轮：抽取 {len(batch_ips)} 个 IP "
            f"({PREFERRED_LABEL} {from_pref} / 其他 {from_other})，"
            f"累计收集 {len(collected)}/{target}"
        )

        logger.info(f"  🌐 HTTP 400 过滤...")
        ips_400 = filter_400_ips(batch_ips, max_workers)
        if not ips_400:
            continue

        logger.info(f"  🔍 TCP 测试...")
        tcp_ok = test_tcp_batch(ips_400, max_workers)
        if not tcp_ok:
            continue

        latency_top = latency_filter(tcp_ok, LATENCY_FILTER_PCT)
        logger.info(f"  🔍 延迟前 {LATENCY_FILTER_PCT}%：{len(latency_top)} 个 IP")

        if args.skip_bandwidth:
            for ip, delay in latency_top:
                collected.append((ip, delay, 0, calculate_score(delay, 0)))
        else:
            logger.info(f"  ⚡ 带宽测试...")
            for ip, delay in latency_top:
                bw = test_bandwidth(ip)
                score = calculate_score(delay, bw)
                collected.append((ip, delay, bw, score))
                if bw > 0:
                    logger.info(f"    ✅ {ip} 延迟={delay}ms 带宽={bw:.2f}Mbps 评分={score}")
                else:
                    logger.info(f"    ⚠️ {ip} 延迟={delay}ms 带宽=0Mbps")

        seen_final = set()
        deduped = []
        for item in collected:
            if item[0] not in seen_final:
                seen_final.add(item[0])
                deduped.append(item)
        collected = deduped

        _save_results(collected, args.output_dir)
        logger.info(f"  📊 第 {round_num} 轮结束：累计 {len(collected)}/{target}")

    collected.sort(key=lambda x: x[3], reverse=True)
    collected = collected[:target]

    # ===== 最终结果地理信息（利用缓存，通常无需重复查询）=====
    final_ips = [ip for ip, _, _, _ in collected]
    if not args.skip_geo:
        batch_geo_lookup(final_ips)

    _save_results(collected, args.output_dir)

    elapsed = round(time.time() - start, 1)
    print(f"\n{'='*60}")
    print(f"✅ 完成！共 {len(collected)} 个优选 IP，耗时 {elapsed}s")
    print(f"  测试轮次: {round_num} | 累计测试: {len(seen_ips)} 个 IP"
          f"（{PREFERRED_LABEL} {cnt_pref} / 其他 {cnt_other}）")
    print(f"📄 输出文件: generated_ips.txt, IPlist.txt, IPlist-Pro.txt, Ranking.txt")
    print(f"{'='*60}")

    if collected:
        print(f"\n🏆 最终优选 IP（地区以 ip.sb 查询为准）:")
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            print(
                f"  [{i:>2}/{len(collected)}] {ip:<16} "
                f"地区={_geo_brief(geo_cache, ip):<20} "
                f"延迟={delay:>4}ms 带宽={bw:>6.2f}Mbps 评分={score}"
            )


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        print(f"未捕获异常: {e}")
        traceback.print_exc()
        sys.exit(1)