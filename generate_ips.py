#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CFIPS 优选 IP 采集器（HK/JP/SG/KR/TW 优先版）
==============================================
- 地区判定：https://<ip>/cdn-cgi/trace 的 colo + zip.cm location
- 优先地区：HK / JP / SG / KR / TW
- 主循环条件：优先地区未达 target 就继续；优先地区满则提前结束
- 输出：优先地区在前，其他地区补足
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
FALLBACK_CIDRS = ["104.26.0.0/16"]
HTTP_TIMEOUT = 5
TCP_TIMEOUT = 3
TRACE_TIMEOUT = 5
MAX_WORKERS = 200
TRACE_WORKERS = 80
BATCH_SIZE = 500
BANDWIDTH_TEST_URLS = [
    "https://speed.cloudflare.com/__down?bytes={size}",
    "https://cp.cloudflare.com/__down?bytes={size}",
]
BANDWIDTH_TEST_SIZE = 5 * 1024 * 1024
BANDWIDTH_TIMEOUT = 15
BANDWIDTH_WORKERS = 20
LATENCY_FILTER_PCT = 30

# ===== zip.cm 源 =====
ZIP_CM_URL = "https://zip.cm.edu.kg/all.txt"

# ===== 地区判定（HK/JP/SG/KR/TW 优先）=====
# HKG=香港, NRT=东京, KIX=大阪, SIN=新加坡, ICN=首尔, TPE=台北
PREFERRED_COLOS = {"HKG", "NRT", "KIX", "SIN", "ICN", "TPE"}
PREFERRED_LOCATION_KEYWORDS = (
    "HK", "HONGKONG", "HONG KONG",
    "JP", "JAPAN", "TOKYO", "OSAKA",
    "SG", "SINGAPORE",
    "KR", "KOREA", "SEOUL",
    "TW", "TAIWAN", "TAIPEI",
)

MAX_CIDR_EXPAND = 20000  # 单个 CIDR 超过这个地址数自动抽样

# ===== HTTP 会话 =====
session = requests.Session()
session.headers.update({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
})
adapter = requests.adapters.HTTPAdapter(pool_connections=50, pool_maxsize=100, max_retries=2)
session.mount('http://', adapter)
session.mount('https://', adapter)

# 全局缓存
geo_cache = {}           # {ip: {"colo": "HKG", "colo_checked": True}}
zip_location_cache = {}  # {ip: "HK"}


# ===== 获取 Cloudflare CIDR =====
def fetch_cloudflare_cidrs():
    try:
        resp = session.get(CLOUDFLARE_IPS_V4_URL, timeout=10)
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


# ===== 从 zip.cm 获取 IP（保留 location 字段）=====
def fetch_ips_from_zip_cm(url=ZIP_CM_URL):
    result = []
    try:
        resp = session.get(url, timeout=15)
        resp.raise_for_status()
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith('#') or ':' not in line:
                continue
            ip_str, rest = line.split(':', 1)
            port_part, _, location = rest.partition('#')
            if port_part.strip() != '443':
                continue
            ip_str = ip_str.strip()
            location = location.strip()
            try:
                ipaddress.ip_address(ip_str)
            except ValueError:
                logger.warning(f"  ⚠️ 跳过非法 IP: {ip_str}")
                continue
            result.append((ip_str, location))

        seen = {}
        for ip, loc in result:
            if ip not in seen:
                seen[ip] = loc
        deduped = [(ip, loc) for ip, loc in seen.items()]
        logger.info(f"✅ 从 {url} 获取到 {len(deduped)} 个端口 443 的 IP（带 location）")
        return deduped
    except Exception as e:
        logger.error(f"❌ 获取 {url} 失败: {e}")
        return []


# ===== CIDR 展开（带 OOM 保护）=====
def generate_ips_from_cidr(cidr, sample=0):
    net = ipaddress.ip_network(cidr, strict=False)
    total = net.num_addresses
    host_count = max(0, total - 2)

    if host_count <= 0:
        return []

    if sample > 0 and host_count > sample:
        hosts = set()
        base = int(net.network_address)
        attempts = 0
        while len(hosts) < sample and attempts < sample * 3:
            offset = random.randint(1, host_count)
            hosts.add(str(ipaddress.IPv4Address(base + offset)))
            attempts += 1
        logger.info(f"  随机抽样 {len(hosts)} 个 IP（{cidr} 共 {total} 个地址）")
        return list(hosts)

    if sample == 0 and host_count > MAX_CIDR_EXPAND:
        logger.warning(f"  ⚠️ {cidr} 有 {total} 个地址，超过 {MAX_CIDR_EXPAND}，自动抽样")
        return generate_ips_from_cidr(cidr, sample=MAX_CIDR_EXPAND)

    return [str(ip) for ip in net.hosts()]


# ===== colo 检查 =====
def check_colo(ip, timeout=TRACE_TIMEOUT):
    try:
        resp = session.get(
            f"https://{ip}/cdn-cgi/trace",
            timeout=timeout,
            verify=False,
        )
        if resp.status_code != 200:
            return ""
        for line in resp.text.splitlines():
            if line.startswith("colo="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return ""


def batch_check_colo(ips, max_workers=TRACE_WORKERS):
    if not ips:
        return
    done = 0
    total = len(ips)
    for i in range(0, total, BATCH_SIZE):
        batch = ips[i:i + BATCH_SIZE]
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(check_colo, ip): ip for ip in batch}
            for f in as_completed(futures):
                done += 1
                ip = futures[f]
                try:
                    colo = f.result() or ""
                except Exception:
                    colo = ""
                entry = geo_cache.setdefault(ip, {})
                entry["colo"] = colo
                entry["colo_checked"] = True
                if done % 500 == 0:
                    logger.info(f"  colo 检查进度: {done}/{total}")


def is_preferred_location(loc):
    if not loc:
        return False
    loc_upper = loc.upper()
    for kw in PREFERRED_LOCATION_KEYWORDS:
        if kw in loc_upper:
            return True
    return False


def is_preferred_ip(ip):
    """HKG/NRT/KIX/SIN/ICN/TPE 或 location 含 HK/JP/SG/KR/TW 即优先。"""
    g = geo_cache.get(ip, {})
    if g.get("colo") in PREFERRED_COLOS:
        return True
    if is_preferred_location(zip_location_cache.get(ip, "")):
        return True
    return False


def geo_brief(ip):
    g = geo_cache.get(ip, {})
    colo = g.get("colo", "")
    loc = zip_location_cache.get(ip, "")
    parts = []
    if colo:
        parts.append(f"colo={colo}")
    if loc:
        parts.append(f"loc={loc}")
    return " ".join(parts) if parts else "未知"


# ===== HTTP 400 过滤 =====
def check_http_400(ip):
    try:
        resp = session.request(
            "HEAD",
            f"http://{ip}:443/",
            timeout=HTTP_TIMEOUT,
            allow_redirects=False,
            verify=False,
        )
        if resp.status_code in (400, 405):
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
                except Exception:
                    pass
                if done % 1000 == 0:
                    logger.info(f"  HTTP 过滤进度: {done}/{total}（已找到 {len(valid)} 个）")
    logger.info(f"✅ HTTP 400 过滤: {total} → {len(valid)}")
    return valid


# ===== TCP 连通性 =====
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
        except Exception:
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
                except Exception:
                    pass
                if done % 1000 == 0:
                    logger.info(f"  TCP 进度: {done}/{total}（已找到 {len(available)} 个）")
    logger.info(f"✅ TCP 测试: {total} → {len(available)}")
    return available


# ===== 延迟筛选（优先地区全保留，其他按百分比截断）=====
def latency_filter_with_priority(ip_delay_list, percentage=LATENCY_FILTER_PCT, pref_max=80):
    if not ip_delay_list:
        return []

    pref = [x for x in ip_delay_list if is_preferred_ip(x[0])]
    other = [x for x in ip_delay_list if not is_preferred_ip(x[0])]

    if len(pref) > pref_max:
        pref.sort(key=lambda x: x[1])
        pref = pref[:pref_max]

    other_sorted = sorted(other, key=lambda x: x[1])
    keep_n = max(1, int(len(other_sorted) * percentage / 100))
    kept_other = other_sorted[:keep_n]

    return pref + kept_other


# ===== 带宽测试 =====
def test_bandwidth(ip):
    urls = [url.format(size=BANDWIDTH_TEST_SIZE) for url in BANDWIDTH_TEST_URLS]
    best_speed = 0
    for url in urls:
        for _ in range(3):
            try:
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
            except Exception:
                continue
    return best_speed


def test_bandwidth_batch(ip_delay_list, max_workers=BANDWIDTH_WORKERS):
    results = []
    if not ip_delay_list:
        return results
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(test_bandwidth, ip): (ip, delay)
                   for ip, delay in ip_delay_list}
        for f in as_completed(futures):
            ip, delay = futures[f]
            try:
                bw = f.result()
            except Exception:
                bw = 0
            score = calculate_score(delay, bw)
            results.append((ip, delay, bw, score))
            if bw > 0:
                logger.info(f"    ✅ {ip} 延迟={delay}ms 带宽={bw:.2f}Mbps "
                            f"{geo_brief(ip)} 评分={score}")
            else:
                logger.info(f"    ⚠️ {ip} 延迟={delay}ms 带宽=0Mbps {geo_brief(ip)}")
    return results


# ===== 评分 =====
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


# ===== 保存 =====
def _save_results(collected, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    with open(os.path.join(output_dir, 'IPlist.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")
    with open(os.path.join(output_dir, 'IPlist-Pro.txt'), 'w') as f:
        for ip, delay, bw, score in collected:
            f.write(f"{ip}  # {geo_brief(ip)} delay={delay}ms "
                    f"bw={bw:.2f}Mbps score={score}\n")
    with open(os.path.join(output_dir, 'Ranking.txt'), 'w') as f:
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            f.write(f"[{i}/{len(collected)}] {ip} {geo_brief(ip)} "
                    f"延迟={delay}ms 带宽={bw:.2f}Mbps 评分={score}\n")
    with open(os.path.join(output_dir, 'generated_ips.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")


# ===== 合并：优先地区优先，其他补足 =====
def merge_priority_first(collected, target):
    pref = [x for x in collected if is_preferred_ip(x[0])]
    other = [x for x in collected if not is_preferred_ip(x[0])]
    pref.sort(key=lambda x: x[3], reverse=True)
    other.sort(key=lambda x: x[3], reverse=True)
    return (pref + other)[:target]


# ===== 主程序 =====
def main():
    parser = argparse.ArgumentParser(description="CFIPS 优选 IP 采集器（HK/JP/SG/KR/TW 优先）")
    parser.add_argument("--cidr", nargs="+", default=None)
    parser.add_argument("--sample", type=int, default=0,
                        help=f"从 CIDR 随机抽样 N 个 IP（0=全部，超 {MAX_CIDR_EXPAND} 自动抽样）")
    parser.add_argument("--workers", type=int, default=MAX_WORKERS)
    parser.add_argument("--trace-workers", type=int, default=TRACE_WORKERS)
    parser.add_argument("--http-timeout", type=float, default=HTTP_TIMEOUT)
    parser.add_argument("--skip-bandwidth", action="store_true")
    parser.add_argument("--skip-colo", action="store_true",
                        help="跳过 colo 检查（地区仅依赖 zip.cm location）")
    parser.add_argument("--output-dir", default=".")
    parser.add_argument("--target-count", type=int, default=100)
    parser.add_argument("--zip-cm-url", default=ZIP_CM_URL)
    parser.add_argument("--no-zip-cm", action="store_true")
    args = parser.parse_args()

    start = time.time()
    target = args.target_count
    max_workers = args.workers

    # 1. CIDR
    if args.cidr:
        cidrs = args.cidr
        logger.info(f"使用手动指定的 {len(cidrs)} 个 CIDR")
    else:
        cidrs = fetch_cloudflare_cidrs()

    cidr_pool = []
    for cidr in cidrs:
        cidr_pool.extend(generate_ips_from_cidr(cidr, sample=args.sample))
    cidr_pool = list(dict.fromkeys(cidr_pool))
    logger.info(f"📦 CIDR 展开后: {len(cidr_pool)} 个 IP")

    # 2. zip.cm
    zip_pairs = []
    if not args.no_zip_cm:
        zip_pairs = fetch_ips_from_zip_cm(args.zip_cm_url)
        for ip, loc in zip_pairs:
            if loc:
                zip_location_cache[ip] = loc

    zip_ips = [ip for ip, _ in zip_pairs]

    # 3. 合并去重 + shuffle
    all_candidates = list(dict.fromkeys(zip_ips + cidr_pool))
    random.shuffle(all_candidates)
    if not all_candidates:
        logger.error("❌ 候选池为空")
        sys.exit(1)
    logger.info(f"📦 总候选（去重后）: {len(all_candidates)}")

    # 4. zip.cm 已知优先地区
    zip_pref_ips = [ip for ip in zip_ips
                    if is_preferred_location(zip_location_cache.get(ip, ""))]
    logger.info(f"🎯 zip.cm 已知优先地区 IP: {len(zip_pref_ips)}")

    # ===== 主循环：优先地区未满就继续 =====
    round_num = 0
    collected_pref = []
    collected_other = []
    seen_ips = set()

    while len(collected_pref) < target:
        remaining = [ip for ip in all_candidates if ip not in seen_ips]
        if not remaining:
            logger.warning(
                f"⚠️ 候选池耗尽，优先地区收集到 {len(collected_pref)}/{target}，"
                f"剩余名额用其他地区补足"
            )
            break

        round_num += 1
        batch_size = min(max(target * 3, 50), len(remaining))
        batch_ips = []
        hint_avail = [ip for ip in zip_pref_ips if ip not in seen_ips]
        if hint_avail:
            # 已知优先地区全抽
            n = min(len(hint_avail), batch_size)
            batch_ips.extend(random.sample(hint_avail, n))
        need = batch_size - len(batch_ips)
        if need > 0:
            other_avail = [ip for ip in remaining if ip not in batch_ips]
            n = min(need, len(other_avail))
            if n > 0:
                batch_ips.extend(random.sample(other_avail, n))

        if not batch_ips:
            logger.error("❌ 无法抽取更多 IP")
            break

        seen_ips.update(batch_ips)
        logger.info(
            f"\n🔄 第 {round_num} 轮：抽取 {len(batch_ips)} 个 IP，"
            f"优先地区累计 {len(collected_pref)}/{target}"
        )

        logger.info("  🌐 HTTP 400 过滤...")
        ips_400 = filter_400_ips(batch_ips, max_workers)
        if not ips_400:
            continue

        logger.info("  🔍 TCP 测试...")
        tcp_ok = test_tcp_batch(ips_400, max_workers)
        if not tcp_ok:
            continue

        if not args.skip_colo:
            need_colo = [ip for ip, _ in tcp_ok
                         if not geo_cache.get(ip, {}).get("colo_checked")]
            if need_colo:
                logger.info(f"  🌍 colo 检查（{len(need_colo)} 个 IP）...")
                batch_check_colo(need_colo, args.trace_workers)
            pref_now = sum(1 for ip, _ in tcp_ok if is_preferred_ip(ip))
            logger.info(f"    🎯 本轮优先(HK/JP/SG/KR/TW): {pref_now} | "
                        f"其他: {len(tcp_ok) - pref_now}")

        latency_top = latency_filter_with_priority(tcp_ok, LATENCY_FILTER_PCT)
        logger.info(f"  🔍 延迟筛选后: {len(latency_top)} 个 IP")

        if args.skip_bandwidth:
            results = [(ip, delay, 0, calculate_score(delay, 0))
                       for ip, delay in latency_top]
        else:
            logger.info(f"  ⚡ 带宽测试（并发 {BANDWIDTH_WORKERS}）...")
            results = test_bandwidth_batch(latency_top, BANDWIDTH_WORKERS)

        # 分桶
        for item in results:
            if is_preferred_ip(item[0]):
                collected_pref.append(item)
            else:
                collected_other.append(item)

        snapshot = merge_priority_first(
            collected_pref + collected_other, target
        )
        _save_results(snapshot, args.output_dir)
        logger.info(
            f"  📊 第 {round_num} 轮：优先={len(collected_pref)} "
            f"其他={len(collected_other)} → 目标={target}"
        )

    # 最终：优先地区优先，其他补足
    collected = merge_priority_first(
        collected_pref + collected_other, target
    )
    _save_results(collected, args.output_dir)

    elapsed = round(time.time() - start, 1)
    print(f"\n{'='*60}")
    print(f"✅ 完成！共 {len(collected)} 个优选 IP，耗时 {elapsed}s")
    print(f"  优先(HK/JP/SG/KR/TW): {len(collected_pref)} | "
          f"其他: {len(collected_other)} | 轮次: {round_num} | "
          f"测试过: {len(seen_ips)}")
    print(f"📄 输出: generated_ips.txt, IPlist.txt, IPlist-Pro.txt, Ranking.txt")
    print(f"{'='*60}")

    if collected:
        print("\n🏆 最终优选（HK/JP/SG/KR/TW 优先）:")
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            mark = "★" if is_preferred_ip(ip) else " "
            print(f"  {mark}[{i:>2}/{len(collected)}] {ip:<16} "
                  f"{geo_brief(ip):<28} 延迟={delay:>4}ms "
                  f"带宽={bw:>6.2f}Mbps 评分={score}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        print(f"未捕获异常: {e}")
        traceback.print_exc()
        sys.exit(1)