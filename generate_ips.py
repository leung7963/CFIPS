#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CFIPS 优选 IP 采集器（CIDR 扫描版 - 步骤 1/2）
================================================
从 Cloudflare 官方 ips-v4 动态获取 CIDR → 生成 IP → HTTP 400 过滤（http://ip:443）
→ 并发测速 → 输出排序结果。
同时支持从 zip.cm.edu.kg/all.txt 拉取端口 443 的 IP。

抽取优先级：zip 源 HK/JP/SG 地区 → zip 源其他地区 → CIDR 池。
最终结果会附带 IP 地理信息（国家/地区）。

用法：
  python generate_ips.py                    # 自动从 cloudflare.com/ips-v4 获取 CIDR
  python generate_ips.py --cidr 104.26.0.0/20   # 自定义单个 CIDR（覆盖自动获取）
  python generate_ips.py --cidr 104.26.0.0/16 162.159.0.0/16   # 多个 CIDR（覆盖自动获取）
  python generate_ips.py --cidr 104.26.0.0/16 --workers 100 --http-timeout 5
  python generate_ips.py --no-zip-cm        # 禁用 zip.cm 源，仅用 CIDR
  python generate_ips.py --skip-geo         # 跳过地理位置查询
"""

import os
import sys
import time
import random
import ipaddress
import socket
import logging
import argparse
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
FALLBACK_CIDRS = ["104.26.0.0/16"]  # 网络异常时的回退段
TEST_URL = "https://speed.cloudflare.com"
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

# ===== zip.cm 源配置 =====
ZIP_CM_URL = "https://raw.githubusercontent.com/YiMing918/ym-cfip/main/data/relay.txt"
# 优先地区关键词（location 中任意位置包含其中之一即视为优先地区）
PREFERRED_KEYWORDS = ("HK", "HKG", "JP", "JPN", "SG", "SGP", "KR", "TW", "SINGAPORE", "US")

# ===== 新增：地理查询配置（ip-api.com 批量接口）=====
IP_API_BATCH_URL = "http://ip-api.com/batch"
IP_API_FIELDS = "status,query,country,countryCode,regionName,city"
GEO_BATCH_SIZE = 100   # ip-api.com /batch 单次最多 100 个 IP

# ===== 会话 =====
session = requests.Session()
session.headers.update({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
})
adapter = requests.adapters.HTTPAdapter(pool_connections=50, pool_maxsize=100, max_retries=2)
session.mount('http://', adapter)
session.mount('https://', adapter)


# ===== 动态获取 Cloudflare CIDR =====
def fetch_cloudflare_cidrs():
    """从 https://www.cloudflare.com/ips-v4/ 获取最新 CIDR 列表"""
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


# ===== 地区判断：HK / JP / SG 优先（包含匹配，宽松） =====
def is_preferred_region(location):
    """
    只要 location 字符串中任意位置包含 HK/JP/SG（或其常见变体）即视为优先地区。
    兼容写法：
      HK56 [Emilia中转] / HK-01 / hk / [HK中转] / HKG / JP Tokyo / SG/Singapore / Singapore ...
    """
    if not location:
        return False
    loc = location.upper()
    return any(k in loc for k in PREFERRED_KEYWORDS)


# ===== 从 zip.cm 获取 443 端口 IP（分离优先地区与其它地区）=====
def fetch_ips_from_zip_cm(url=ZIP_CM_URL):
    """
    从 zip.cm.edu.kg/all.txt 获取端口为 443 的 IP。
    文件格式：每行 ip:port 或 ip:port#location
    返回：(preferred_ips, other_ips)
      - preferred_ips: location 属于 HK/JP/SG 的 IP
      - other_ips:     其它地区 IP
    """
    preferred = []
    others = []
    try:
        resp = session.get(url, timeout=15, verify=False)
        resp.raise_for_status()
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if ':' not in line:
                continue

            # 只按第一个冒号切：左边 IP，右边 port#location
            ip_str, rest = line.split(':', 1)
            ip_str = ip_str.strip()

            if '#' in rest:
                port_val, location = rest.split('#', 1)
            else:
                port_val, location = rest, ""

            if port_val.strip() != '443':
                continue

            try:
                ipaddress.ip_address(ip_str)
            except ValueError:
                logger.warning(f"  ⚠️ 跳过非法 IP: {ip_str}")
                continue

            if is_preferred_region(location):
                preferred.append(ip_str)
            else:
                others.append(ip_str)

        # 去重
        preferred = list(dict.fromkeys(preferred))
        others = list(dict.fromkeys(others))
        # 从 others 剔除与 preferred 重复的
        pref_set = set(preferred)
        others = [ip for ip in others if ip not in pref_set]

        logger.info(
            f"✅ 从 {url} 获取到 {len(preferred) + len(others)} 个端口 443 的 IP "
            f"(HK/JP/SG 优先: {len(preferred)} | 其它: {len(others)})"
        )
    except Exception as e:
        logger.error(f"❌ 获取 {url} 失败: {e}")
    return preferred, others


# ===== IP 生成 =====
def generate_ips_from_cidr(cidr, sample=0):
    net = ipaddress.ip_network(cidr, strict=False)
    all_hosts = [str(ip) for ip in net.hosts()]
    if sample > 0 and len(all_hosts) > sample:
        all_hosts = random.sample(all_hosts, sample)
        logger.info(f"  随机抽样 {sample} 个 IP（共 {net.num_addresses} 个）")
    return all_hosts


# ===== 阶段 1：HTTP 状态码 400 过滤（请求 http://ip:443）=====
def check_http_400(ip):
    """
    Cloudflare 节点的 443 端口是 HTTPS 端口，
    用 http:// 明文请求访问该端口时，正常会返回 400 Bad Request。
    以此作为「该 IP 的 443 端口是可用 Cloudflare 节点」的判据。
    """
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


# ===== 新增：批量查询 IP 地理信息（ip-api.com /batch，单次最多 100 个）=====
def batch_geo_lookup(ips, batch_size=GEO_BATCH_SIZE):
    """
    批量查询 IP 地理信息。
    返回 {ip: {"country": ..., "countryCode": ..., "region": ..., "city": ...}}
    单个 IP 查询失败时填充 Unknown，不影响其它 IP。
    """
    geo_map = {}
    if not ips:
        return geo_map

    for i in range(0, len(ips), batch_size):
        chunk = ips[i:i + batch_size]
        payload = [{"query": ip, "fields": IP_API_FIELDS} for ip in chunk]
        try:
            resp = session.post(IP_API_BATCH_URL, json=payload, timeout=15)
            resp.raise_for_status()
            results = resp.json()
            if isinstance(results, list):
                for item in results:
                    q = item.get("query", "")
                    if item.get("status") == "success":
                        geo_map[q] = {
                            "country": item.get("country", ""),
                            "countryCode": item.get("countryCode", ""),
                            "region": item.get("regionName", ""),
                            "city": item.get("city", ""),
                        }
                    else:
                        geo_map[q] = {"country": "Unknown", "countryCode": "", "region": "", "city": ""}
        except Exception as e:
            logger.warning(f"  ⚠️ 地理查询批次失败（{len(chunk)} 个 IP）: {e}")
        # 兜底：未查到结果的 IP 填 Unknown
        for ip in chunk:
            geo_map.setdefault(
                ip, {"country": "Unknown", "countryCode": "", "region": "", "city": ""}
            )
        # 避免触发 ip-api.com 免费限速（45次/分钟）
        if i + batch_size < len(ips):
            time.sleep(0.5)

    return geo_map


def _geo_brief(geo_map, ip):
    """返回形如 'US/California' 的简短地区描述"""
    g = geo_map.get(ip, {})
    cc = g.get("countryCode", "")
    region = g.get("region", "")
    country = g.get("country", "")
    if cc and region:
        return f"{cc}/{region}"
    if cc:
        return cc
    if country:
        return country
    return "未知"


# ===== 保存结果（新增 geo_map 参数，输出中带上地区）=====
def _save_results(collected, output_dir, geo_map=None):
    os.makedirs(output_dir, exist_ok=True)
    geo_map = geo_map or {}

    with open(os.path.join(output_dir, 'IPlist.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            g = geo_map.get(ip, {})
            cc = g.get("countryCode", "")
            region = g.get("region", "")
            if cc and region:
                f.write(f"{ip}#{cc}-{region}\n")
            elif cc:
                f.write(f"{ip}#{cc}\n")
            else:
                f.write(f"{ip}\n")

    with open(os.path.join(output_dir, 'IPlist-Pro.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            g = geo_map.get(ip, {})
            cc = g.get("countryCode", "")
            region = g.get("region", "")
            if cc and region:
                f.write(f"{ip}#{cc}-{region}\n")
            elif cc:
                f.write(f"{ip}#{cc}\n")
            else:
                f.write(f"{ip}\n")

    with open(os.path.join(output_dir, 'Ranking.txt'), 'w') as f:
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            g = geo_map.get(ip, {})
            country = g.get("country", "")
            region = g.get("region", "")
            city = g.get("city", "")
            geo_parts = [p for p in (country, region, city) if p]
            geo_str = "/".join(geo_parts) if geo_parts else "未知"
            f.write(
                f"[{i}/{len(collected)}] {ip} 地区={geo_str} "
                f"延迟={delay}ms 带宽={bw:.2f}Mbps 评分={score}\n"
            )

    with open(os.path.join(output_dir, 'generated_ips.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")


# ===== 三级优先级抽取：zip[HK/JP/SG] → zip[其它] → cidr =====
def pick_priority_batch(zip_pref_pool, zip_other_pool, cidr_pool, seen_ips, batch_size):
    """
    按三级优先级抽取：先 zip 优先地区 → 再 zip 其它地区 → 最后 cidr。
    返回 (batch_ips, from_pref, from_zip_other, from_cidr)
    """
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

    n_pref = take(zip_pref_pool)
    n_other = take(zip_other_pool)
    n_cidr = take(cidr_pool)

    return batch, n_pref, n_other, n_cidr


# ===== 主程序 =====
def main():
    parser = argparse.ArgumentParser(description="CFIPS CIDR 扫描优选 IP 采集器（zip HK/JP/SG 优先）")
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
    # ===== 新增：地理查询开关 =====
    parser.add_argument("--skip-geo", action="store_true",
                        help="跳过地理位置查询（不输出地区信息）")
    args = parser.parse_args()

    start = time.time()
    target = args.target_count
    max_workers = args.workers
    http_timeout = args.http_timeout

    # ===== CIDR 来源 =====
    if args.cidr:
        cidrs = args.cidr
        logger.info(f"使用手动指定的 {len(cidrs)} 个 CIDR")
    else:
        cidrs = fetch_cloudflare_cidrs()

    # ===== 生成 CIDR IP 池 =====
    cidr_pool = []
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        cidr_pool.extend([str(ip) for ip in net.hosts()])
    cidr_pool = list(dict.fromkeys(cidr_pool))

    # ===== 获取 zip.cm 443 端口 IP 池（优先/其它 分离）=====
    zip_pref_pool = []
    zip_other_pool = []
    if not args.no_zip_cm:
        zip_pref_pool, zip_other_pool = fetch_ips_from_zip_cm(args.zip_cm_url)

    # ===== 去重：zip 池中的 IP 从 CIDR 池剔除 =====
    zip_set = set(zip_pref_pool) | set(zip_other_pool)
    cidr_pool = [ip for ip in cidr_pool if ip not in zip_set]

    total_candidates = len(zip_pref_pool) + len(zip_other_pool) + len(cidr_pool)

    round_num = 0
    collected = []
    seen_ips = set()
    cnt_pref = cnt_other = cnt_cidr = 0
    geo_map = {}

    cidr_summary = " + ".join(cidrs[:5]) + (f" ... 共 {len(cidrs)} 个" if len(cidrs) > 5 else "")
    print("=" * 60)
    print(f"CFIPS CIDR 扫描优选 IP 采集器（zip HK/JP/SG 优先）")
    print(f"CIDR 来源: {'手动指定' if args.cidr else 'Cloudflare 官方 ips-v4'}")
    print(f"CIDR 摘要: {cidr_summary}")
    print(f"zip.cm 源: {'禁用' if args.no_zip_cm else args.zip_cm_url}")
    print(f"zip 池: HK/JP/SG={len(zip_pref_pool)} | 其它={len(zip_other_pool)} | CIDR={len(cidr_pool)}")
    print(f"抽取策略: zip[HK/JP/SG] → zip[其它] → CIDR")
    print(f"地理查询: {'禁用' if args.skip_geo else IP_API_BATCH_URL}")
    print(f"总候选: {total_candidates}")
    print(f"目标: 随机抽取直到获得 {target} 个有延迟+带宽的 IP")
    print("=" * 60)

    while len(collected) < target:
        round_num += 1

        pref_rem = len([ip for ip in zip_pref_pool if ip not in seen_ips])
        other_rem = len([ip for ip in zip_other_pool if ip not in seen_ips])
        cidr_rem = len([ip for ip in cidr_pool if ip not in seen_ips])
        total_rem = pref_rem + other_rem + cidr_rem

        if total_rem == 0:
            logger.error(f"❌ 候选池中所有 IP 已测试完毕，仍差 {target - len(collected)} 个")
            break

        batch_size = min(max(target * 3, 50), total_rem)
        batch_ips, from_pref, from_other, from_cidr = pick_priority_batch(
            zip_pref_pool, zip_other_pool, cidr_pool, seen_ips, batch_size
        )
        if not batch_ips:
            logger.error(f"❌ 无法抽取更多 IP，仍差 {target - len(collected)} 个")
            break

        seen_ips.update(batch_ips)
        cnt_pref += from_pref
        cnt_other += from_other
        cnt_cidr += from_cidr

        logger.info(
            f"\n🔄 第 {round_num} 轮：抽取 {len(batch_ips)} 个 IP "
            f"(HK/JP/SG {from_pref} / zip其它 {from_other} / cidr {from_cidr})，"
            f"剩余 HK/JP/SG={pref_rem - from_pref}，累计收集 {len(collected)}/{target}"
        )

        logger.info(f"  🌐 HTTP 400 过滤（http://ip:443）...")
        ips_400 = filter_400_ips(batch_ips, max_workers)
        if not ips_400:
            logger.info(f"  ⏭️ 本轮无 400 IP，继续下一轮")
            continue

        logger.info(f"  🔍 TCP 测试...")
        tcp_ok = test_tcp_batch(ips_400, max_workers)
        if not tcp_ok:
            logger.info(f"  ⏭️ 本轮无 TCP 可用 IP，继续下一轮")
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
                    logger.info(f"    ⚠️ {ip} 延迟={delay}ms 带宽=0Mbps（跳过）")

        seen_final = set()
        deduped = []
        for item in collected:
            if item[0] not in seen_final:
                seen_final.add(item[0])
                deduped.append(item)
        collected = deduped

        _save_results(collected, args.output_dir, geo_map)
        logger.info(f"  📊 第 {round_num} 轮结束：累计 {len(collected)}/{target} 个优选 IP")

    collected.sort(key=lambda x: x[3], reverse=True)
    collected = collected[:target]

    # ===== 新增：查询最终 IP 的地理位置 =====
    if collected and not args.skip_geo:
        logger.info(f"🌍 查询 {len(collected)} 个 IP 的地理位置...")
        geo_map = batch_geo_lookup([ip for ip, _, _, _ in collected])
        logger.info(f"✅ 地理信息查询完成：{len(geo_map)} 条")

    _save_results(collected, args.output_dir, geo_map)

    elapsed = round(time.time() - start, 1)
    print(f"\n{'='*60}")
    print(f"✅ 完成！共 {len(collected)} 个优选 IP，耗时 {elapsed}s")
    print(f"  测试轮次: {round_num} | 累计测试: {len(seen_ips)} 个 IP"
          f"（HK/JP/SG {cnt_pref} / zip其它 {cnt_other} / cidr {cnt_cidr}）")
    print(f"📄 输出文件: generated_ips.txt, IPlist.txt, IPlist-Pro.txt, Ranking.txt")
    print(f"{'='*60}")

    # ===== 新增：控制台打印最终排名（含地区）=====
    if collected:
        print("\n🏆 最终优选 IP（含地区）:")
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            print(
                f"  [{i:>2}/{len(collected)}] {ip:<16} "
                f"地区={_geo_brief(geo_map, ip):<20} "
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