#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CFIPS 优选 IP 采集器（CIDR 扫描版 - 步骤 1/2）
================================================
抽取优先级：Senflare 源 HK/JP/SG → Senflare 源其它 → CIDR 池。
阶段1：ASN 黑名单过滤 + CF 反代验证（多信号 + EIV 检测）
→ 阶段2：TCP → 阶段3：延迟 → 阶段4：带宽
采集完成后自动查询 IP 地理位置。

用法：
  python generate_ips.py                    # 自动从 cloudflare.com/ips-v4 获取 CIDR
  python generate_ips.py --cidr 104.26.0.0/20
  python generate_ips.py --no-zip-cm
  python generate_ips.py --no-cf-verify     # 跳过 CF 多信号验证
  python generate_ips.py --no-region        # 跳过地区查询
  python generate_ips.py --no-asn-filter    # 禁用 ASN 黑名单过滤
"""

import os
import sys
import time
import ssl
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
MAX_WORKERS = 200
BATCH_SIZE = 500

BANDWIDTH_TEST_URLS = [
    "https://cachefly.cachefly.net/10mb.test",
    "https://speedtest.tele2.net/10MB.zip",
]
BANDWIDTH_TEST_SIZE = 10 * 1024 * 1024
BANDWIDTH_TIMEOUT = 15
LATENCY_FILTER_PCT = 30

# ===== Senflare 源配置 =====
ZIP_CM_URL = (
    "https://raw.githubusercontent.com/djbadboy-56959566-qq-com/"
    "Senflare-Proxy-Test-djkyc/main2/Senflare-Proxy.txt"
)
PREFERRED_REGIONS = {"HK", "JP", "SG"}

# ===== 地区查询配置 =====
GEO_API_URL = "http://ip-api.com/batch?lang=zh-CN"
GEO_BATCH_LIMIT = 100
GEO_TIMEOUT = 15

# ===================================================================
# ASN 黑名单（可自行增删）
# 已知高频触发 EIV 1034 的 ASN：
#   AS64267 - Sprious LLC（用户反馈的 139.180.195.6 所在 ASN）
#   AS209242 - GoDaddy（社区反馈的 1034 案例）
#   AS54252 - SP-NYJ / Sprious LLC（Sprious 关联 ASN）
# ===================================================================
BLOCKED_ASNS = {
    "AS64267",   # Sprious LLC - 高发 EIV 1034
    "AS54252",   # Sprious LLC 关联 ASN
    "AS209242",  # GoDaddy - 社区确认 1034 案例
    # 在此继续添加你观察到的其他 ASN，格式 "AS12345"
}

# ===== EIV 错误码 =====
EIV_ERROR_CODES = ("error=1034", "error=1020")

# ===== 会话 =====
session = requests.Session()
session.headers.update({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
})
adapter = requests.adapters.HTTPAdapter(pool_connections=50, pool_maxsize=100, max_retries=2)
session.mount('http://', adapter)
session.mount('https://', adapter)


# ===== ASN 查询（ip-api.com 单 IP 接口）=====
def fetch_asn(ip):
    """
    查询单个 IP 的 ASN。
    使用 ip-api.com 的 /json/{ip} 接口，返回字段 as 如 "AS64267 Sprious LLC"。
    提取 ASN 编号部分（如 "AS64267"）返回；失败返回 None。
    """
    try:
        resp = session.get(
            f"http://ip-api.com/json/{ip}?fields=as",
            timeout=5,
            verify=False,
        )
        if resp.status_code == 200:
            data = resp.json()
            as_str = data.get("as", "")
            if as_str:
                # 格式为 "AS64267 Sprious LLC"，取第一段
                asn = as_str.split(" ", 1)[0].strip().upper()
                if asn.startswith("AS"):
                    return asn
    except Exception:
        pass
    return None


def filter_blocked_asn(ips, max_workers=MAX_WORKERS):
    """
    并发查询 IP 的 ASN，过滤掉 BLOCKED_ASNS 中的 ASN。
    返回 (filtered_ips, blocked_count, asn_stats)
    """
    if not BLOCKED_ASNS:
        return ips, 0, {}

    kept = []
    blocked = 0
    asn_stats = {}
    total = len(ips)
    done = 0

    with ThreadPoolExecutor(max_workers=min(max_workers, 50)) as pool:
        futures = {pool.submit(fetch_asn, ip): ip for ip in ips}
        for f in as_completed(futures):
            done += 1
            ip = futures[f]
            try:
                asn = f.result()
                if asn and asn in BLOCKED_ASNS:
                    blocked += 1
                    asn_stats[asn] = asn_stats.get(asn, 0) + 1
                    logger.info(f"    🚫 跳过 {ip}（ASN={asn} 在黑名单中）")
                else:
                    kept.append(ip)
                    if asn:
                        asn_stats[asn] = asn_stats.get(asn, 0) + 1
            except Exception:
                kept.append(ip)  # 查询失败时保守放行
            if done % 50 == 0:
                logger.info(f"    ASN 查询进度: {done}/{total}（已过滤 {blocked} 个）")

    logger.info(f"✅ ASN 黑名单过滤: {total} → {len(kept)} 个 IP（过滤 {blocked} 个）")
    if blocked:
        blocked_detail = ", ".join(f"{k}={v}" for k, v in sorted(asn_stats.items()) if k in BLOCKED_ASNS)
        logger.info(f"  🚫 被过滤 ASN: {blocked_detail}")
    return kept, blocked, asn_stats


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


# ===== 地区判断 =====
def is_preferred_region(location):
    if not location:
        return False
    loc = location.strip().upper()
    if loc in PREFERRED_REGIONS:
        return True
    head = loc.replace('-', ' ').replace('_', ' ').replace('/', ' ').split(' ', 1)[0]
    if head in PREFERRED_REGIONS:
        return True
    if head in {"HKG", "JPN", "SGP"}:
        return True
    return False


# ===== 从 Senflare 源获取 443 端口 IP =====
def fetch_ips_from_zip_cm(url=ZIP_CM_URL):
    preferred, others = [], []
    try:
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "Referer": "https://github.com/",
        }
        resp = session.get(url, headers=headers, timeout=20, verify=False)
        resp.raise_for_status()
        for line in resp.text.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if '#' in line:
                addr_part, location = line.split('#', 1)
            else:
                addr_part, location = line, ""
            if ':' in addr_part:
                ip_str, port_str = addr_part.rsplit(':', 1)
                port_str = port_str.strip()
            else:
                ip_str, port_str = addr_part.strip(), "443"
            if port_str != '443':
                continue
            try:
                ipaddress.ip_address(ip_str.strip())
            except ValueError:
                logger.warning(f"  ⚠️ 跳过非法 IP: {ip_str}")
                continue
            ip_clean = ip_str.strip()
            if is_preferred_region(location):
                preferred.append(ip_clean)
            else:
                others.append(ip_clean)
        preferred = list(dict.fromkeys(preferred))
        others = list(dict.fromkeys(others))
        pref_set = set(preferred)
        others = [ip for ip in others if ip not in pref_set]
        logger.info(
            f"✅ 从 {url} 获取到 {len(preferred) + len(others)} 个端口 443 的 IP "
            f"(HK/JP/SG 优先: {len(preferred)} | 其它: {len(others)})"
        )
    except Exception as e:
        logger.error(f"❌ 获取 {url} 失败: {e}")
    return preferred, others


# ===================================================================
# 阶段 1：CF 反代验证（多信号 + EIV 检测）
# ===================================================================
def check_cf_proxy(ip):
    """
    多信号验证 IP 是否反代 Cloudflare，并过滤 EIV 受限 IP。
    """
    try:
        resp = session.request(
            "HEAD", f"http://{ip}:443/",
            timeout=HTTP_TIMEOUT, allow_redirects=False, verify=False,
        )
        if resp.status_code != 400:
            return False, []
    except Exception:
        return False, []

    signals = ["http_400"]
    medium_score = 1

    try:
        resp = session.get(
            f"https://{ip}/cdn-cgi/trace",
            timeout=HTTP_TIMEOUT, verify=False, allow_redirects=False,
        )
        text = resp.text or ""
        for code in EIV_ERROR_CODES:
            if code in text:
                return False, [f"eiv_{code.split('=')[1]}"]
        if resp.status_code == 200 and "colo=" in text and "ip=" in text:
            signals.append("cdn_cgi_trace")
            return True, signals
    except Exception:
        pass

    try:
        resp = session.get(
            f"https://{ip}/",
            timeout=HTTP_TIMEOUT, verify=False, allow_redirects=False,
        )
        body = resp.text or ""
        for code in ("1034", "1020"):
            if f"error {code}" in body.lower() or f'"code":{code}' in body:
                return False, [f"eiv_{code}"]

        if resp.status_code in (400, 403):
            signals.append(f"https_no_sni_{resp.status_code}")
            medium_score += 1
    except requests.exceptions.SSLError:
        signals.append("tls_no_sni_fail")
        medium_score += 1
    except Exception:
        pass

    if medium_score < 2:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, 443), timeout=TCP_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    cert_str = str(cert).lower()
                    if "cloudflare" in cert_str:
                        signals.append("cert_cloudflare")
                        medium_score += 1
        except Exception:
            pass

    return medium_score >= 2, signals


def filter_cf_ips(ips, max_workers=MAX_WORKERS):
    valid = []
    signal_stats = {}
    eiv_blocked = 0
    total = len(ips)
    done = 0
    for i in range(0, total, BATCH_SIZE):
        batch = ips[i:i + BATCH_SIZE]
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(check_cf_proxy, ip): ip for ip in batch}
            for f in as_completed(futures):
                done += 1
                ip = futures[f]
                try:
                    is_cf, signals = f.result()
                    if is_cf:
                        valid.append(ip)
                        for s in signals:
                            signal_stats[s] = signal_stats.get(s, 0) + 1
                    else:
                        if any(s.startswith("eiv_") for s in signals):
                            eiv_blocked += 1
                            for s in signals:
                                signal_stats[s] = signal_stats.get(s, 0) + 1
                except:
                    pass
                if done % 500 == 0:
                    logger.info(
                        f"  CF 验证进度: {done}/{total}"
                        f"（已通过 {len(valid)} 个，EIV 拦截 {eiv_blocked} 个）"
                    )
    logger.info(f"✅ CF 反代验证: {total} → {len(valid)} 个 IP（EIV 拦截 {eiv_blocked} 个）")
    if signal_stats:
        stats_str = ", ".join(f"{k}={v}" for k, v in sorted(signal_stats.items()))
        logger.info(f"  📊 信号统计: {stats_str}")
    return valid


# ===== 阶段 2：TCP 测试 =====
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
    available, total, done = [], len(ips), 0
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
                    logger.info(
                        f"  TCP 测试进度: {done}/{total}（已找到 {len(available)} 个可用 IP）"
                    )
    logger.info(f"✅ TCP 测试: {total} → {len(available)} 个可用 IP")
    return available


# ===== 阶段 3：延迟筛选 =====
def latency_filter(ip_delay_list, percentage=LATENCY_FILTER_PCT):
    if not ip_delay_list:
        return []
    sorted_list = sorted(ip_delay_list, key=lambda x: x[1])
    keep = max(1, int(len(sorted_list) * percentage / 100))
    return sorted_list[:keep]


# ===== 阶段 4：带宽测速 =====
def test_bandwidth(ip):
    urls = [url.format(size=BANDWIDTH_TEST_SIZE) if "{size}" in url else url
            for url in BANDWIDTH_TEST_URLS]
    best_speed = 0
    for url in urls:
        for _ in range(2):
            try:
                resp = session.get(url, timeout=BANDWIDTH_TIMEOUT, stream=True, verify=False)
                if resp.status_code == 200:
                    data_size, dl_start = 0, time.time()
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

    return round(delay_score + bw_score + 30, 1)


# ===== 批量查询 IP 地区 =====
def enrich_with_region(collected):
    if not collected:
        return {}
    ips = [item[0] for item in collected]
    region_map = {}

    for i in range(0, len(ips), GEO_BATCH_LIMIT):
        batch = ips[i:i + GEO_BATCH_LIMIT]
        payload = [{"query": ip} for ip in batch]
        try:
            resp = session.post(
                GEO_API_URL, json=payload, timeout=GEO_TIMEOUT, verify=False,
            )
            resp.raise_for_status()
            data = resp.json()
            for item in data:
                ip = item.get("query")
                if not ip:
                    continue
                if item.get("status") == "success":
                    region_map[ip] = {
                        "country": item.get("country", ""),
                        "regionName": item.get("regionName", ""),
                        "city": item.get("city", ""),
                        "isp": item.get("isp", ""),
                    }
                else:
                    region_map[ip] = {
                        "country": "未知", "regionName": "", "city": "", "isp": "",
                    }
        except Exception as e:
            logger.warning(f"  ⚠️ 地区查询失败（batch {i}）: {e}")
            for ip in batch:
                region_map.setdefault(
                    ip, {"country": "未知", "regionName": "", "city": "", "isp": ""}
                )
        if i + GEO_BATCH_LIMIT < len(ips):
            time.sleep(2.0)
    return region_map


# ===== 保存结果 =====
def _save_results(collected, output_dir, region_map=None):
    os.makedirs(output_dir, exist_ok=True)
    region_map = region_map or {}

    with open(os.path.join(output_dir, 'IPlist.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")
    with open(os.path.join(output_dir, 'IPlist-Pro.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")
    with open(os.path.join(output_dir, 'Ranking.txt'), 'w') as f:
        for i, (ip, delay, bw, score) in enumerate(collected, 1):
            loc = region_map.get(ip, {})
            location_str = " / ".join(
                [x for x in [loc.get("country", ""), loc.get("regionName", ""), loc.get("city", "")] if x]
            ) or "未知"
            f.write(
                f"[{i}/{len(collected)}] {ip} 延迟={delay}ms 带宽={bw:.2f}Mbps "
                f"评分={score} 地区={location_str} ISP={loc.get('isp', '')}\n"
            )
    with open(os.path.join(output_dir, 'generated_ips.txt'), 'w') as f:
        for ip, _, _, _ in collected:
            f.write(f"{ip}\n")


# ===== 三级优先级抽取 =====
def pick_priority_batch(zip_pref_pool, zip_other_pool, cidr_pool, seen_ips, batch_size):
    batch, taken = [], set()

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
    parser = argparse.ArgumentParser(description="CFIPS 优选 IP 采集器（ASN 黑名单 + CF 反代验证 + EIV 检测）")
    parser.add_argument("--cidr", nargs="+", default=None)
    parser.add_argument("--sample", type=int, default=0)
    parser.add_argument("--workers", type=int, default=MAX_WORKERS)
    parser.add_argument("--http-timeout", type=float, default=HTTP_TIMEOUT)
    parser.add_argument("--skip-bandwidth", action="store_true")
    parser.add_argument("--output-dir", default=".")
    parser.add_argument("--target-count", type=int, default=16)
    parser.add_argument("--zip-cm-url", default=ZIP_CM_URL)
    parser.add_argument("--no-zip-cm", action="store_true")
    parser.add_argument("--no-region", action="store_true", help="跳过地区查询")
    parser.add_argument("--no-cf-verify", action="store_true",
                        help="跳过 CF 多信号验证，仅用 http 400（不检测 EIV）")
    parser.add_argument("--no-asn-filter", action="store_true",
                        help="禁用 ASN 黑名单过滤")
    args = parser.parse_args()

    start = time.time()
    target, max_workers = args.target_count, args.workers

    if args.cidr:
        cidrs = args.cidr
        logger.info(f"使用手动指定的 {len(cidrs)} 个 CIDR")
    else:
        cidrs = fetch_cloudflare_cidrs()

    cidr_pool = []
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        cidr_pool.extend([str(ip) for ip in net.hosts()])
    cidr_pool = list(dict.fromkeys(cidr_pool))

    zip_pref_pool, zip_other_pool = [], []
    if not args.no_zip_cm:
        zip_pref_pool, zip_other_pool = fetch_ips_from_zip_cm(args.zip_cm_url)

    zip_set = set(zip_pref_pool) | set(zip_other_pool)
    cidr_pool = [ip for ip in cidr_pool if ip not in zip_set]

    total_candidates = len(zip_pref_pool) + len(zip_other_pool) + len(cidr_pool)

    round_num, collected, seen_ips = 0, [], set()
    cnt_pref = cnt_other = cnt_cidr = 0
    total_asn_blocked = 0

    cidr_summary = " + ".join(cidrs[:5]) + (f" ... 共 {len(cidrs)} 个" if len(cidrs) > 5 else "")
    print("=" * 60)
    print("CFIPS 优选 IP 采集器（ASN 黑名单 + CF 反代验证 + EIV 检测）")
    print(f"CIDR 来源: {'手动指定' if args.cidr else 'Cloudflare 官方 ips-v4'}")
    print(f"CIDR 摘要: {cidr_summary}")
    print(f"Senflare 源: {'禁用' if args.no_zip_cm else args.zip_cm_url}")
    print(f"Senflare 池: HK/JP/SG={len(zip_pref_pool)} | 其它={len(zip_other_pool)} | CIDR={len(cidr_pool)}")
    print("抽取策略: Senflare[HK/JP/SG] → Senflare[其它] → CIDR")
    print(f"ASN 黑名单: {'禁用' if args.no_asn_filter else ', '.join(sorted(BLOCKED_ASNS)) or '空'}")
    print(f"CF 反代验证: {'跳过（仅 http 400）' if args.no_cf_verify else '多信号 + EIV 检测'}")
    print(f"总候选: {total_candidates} | 目标: {target} 个优选 IP")
    print("=" * 60)

    while len(collected) < target:
        round_num += 1
        pref_rem = len([ip for ip in zip_pref_pool if ip not in seen_ips])
        other_rem = len([ip for ip in zip_other_pool if ip not in seen_ips])
        cidr_rem = len([ip for ip in cidr_pool if ip not in seen_ips])
        total_rem = pref_rem + other_rem + cidr_rem

        if total_rem == 0:
            logger.error(f"❌ 候选池耗尽，仍差 {target - len(collected)} 个")
            break

        batch_size = min(max(target * 3, 50), total_rem)
        batch_ips, from_pref, from_other, from_cidr = pick_priority_batch(
            zip_pref_pool, zip_other_pool, cidr_pool, seen_ips, batch_size
        )
        if not batch_ips:
            break

        seen_ips.update(batch_ips)
        cnt_pref += from_pref; cnt_other += from_other; cnt_cidr += from_cidr

        logger.info(
            f"\n🔄 第 {round_num} 轮：抽取 {len(batch_ips)} 个 "
            f"(HK/JP/SG {from_pref} / 其它 {from_other} / cidr {from_cidr})，"
            f"剩余 HK/JP/SG={pref_rem - from_pref}，累计 {len(collected)}/{target}"
        )

        # ===== 阶段 0：ASN 黑名单过滤 =====
        if not args.no_asn_filter and BLOCKED_ASNS:
            logger.info(f"  🚫 ASN 黑名单过滤（黑名单: {', '.join(sorted(BLOCKED_ASNS))}）...")
            batch_ips, blocked_this_round, _ = filter_blocked_asn(batch_ips, max_workers)
            total_asn_blocked += blocked_this_round
            if not batch_ips:
                logger.info(f"  ⏭️ 本轮所有 IP 均被 ASN 黑名单过滤，继续下一轮")
                continue

        # ===== 阶段 1：CF 反代验证 =====
        if args.no_cf_verify:
            logger.info(f"  🌐 HTTP 400 过滤（http://ip:443，快速模式）...")
            ips_cf = []

            def _chk(ip):
                try:
                    r = session.request(
                        "HEAD", f"http://{ip}:443/",
                        timeout=HTTP_TIMEOUT, allow_redirects=False, verify=False,
                    )
                    return r.status_code == 400
                except Exception:
                    return False

            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                futures = {pool.submit(_chk, ip): ip for ip in batch_ips}
                for f in as_completed(futures):
                    try:
                        if f.result():
                            ips_cf.append(futures[f])
                    except:
                        pass
            logger.info(f"✅ HTTP 400 过滤: {len(batch_ips)} → {len(ips_cf)} 个 IP")
        else:
            logger.info(f"  🛡️ CF 反代验证（http 400 + trace + SNI + 证书 + EIV 检测）...")
            ips_cf = filter_cf_ips(batch_ips, max_workers)

        if not ips_cf:
            logger.info(f"  ⏭️ 本轮无 CF 反代 IP，继续下一轮")
            continue

        # ===== 阶段 2：TCP 测试 =====
        logger.info(f"  🔍 TCP 测试...")
        tcp_ok = test_tcp_batch(ips_cf, max_workers)
        if not tcp_ok:
            logger.info(f"  ⏭️ 本轮无 TCP 可用 IP，继续下一轮")
            continue

        # ===== 阶段 3：延迟筛选 =====
        latency_top = latency_filter(tcp_ok, LATENCY_FILTER_PCT)
        logger.info(f"  🔍 延迟前 {LATENCY_FILTER_PCT}%：{len(latency_top)} 个 IP")

        # ===== 阶段 4：带宽测速 =====
        if args.skip_bandwidth:
            for ip, delay in latency_top:
                collected.append((ip, delay, 0, calculate_score(delay, 0)))
                logger.info(f"    ✅ {ip} 延迟={delay}ms（跳过带宽测试）")
        else:
            logger.info(f"  ⚡ 带宽测试（{len(latency_top)} 个 IP）...")
            for idx, (ip, delay) in enumerate(latency_top, 1):
                bw = test_bandwidth(ip)
                score = calculate_score(delay, bw)
                collected.append((ip, delay, bw, score))
                if bw > 0:
                    logger.info(f"    ✅ [{idx}/{len(latency_top)}] {ip} 延迟={delay}ms 带宽={bw:.2f}Mbps 评分={score}")
                else:
                    logger.info(f"    ⚠️ [{idx}/{len(latency_top)}] {ip} 延迟={delay}ms 带宽=0Mbps（跳过）")

        seen_final, deduped = set(), []
        for item in collected:
            if item[0] not in seen_final:
                seen_final.add(item[0])
                deduped.append(item)
        collected = deduped
        _save_results(collected, args.output_dir)
        logger.info(f"  📊 第 {round_num} 轮结束：累计 {len(collected)}/{target}")

    collected.sort(key=lambda x: x[3], reverse=True)
    collected = collected[:target]

    region_map = {}
    if not args.no_region and collected:
        logger.info(f"\n🌍 查询 {len(collected)} 个 IP 的地理位置...")
        region_map = enrich_with_region(collected)
        logger.info("✅ 地区查询完成")
        for ip, delay, bw, score in collected:
            loc = region_map.get(ip, {})
            location_str = " / ".join(
                [x for x in [loc.get("country", ""), loc.get("regionName", ""), loc.get("city", "")] if x]
            ) or "未知"
            logger.info(f"    🌐 {ip} → {location_str} (ISP: {loc.get('isp', '未知')})")

    _save_results(collected, args.output_dir, region_map)

    elapsed = round(time.time() - start, 1)
    print(f"\n{'='*60}")
    print(f"✅ 完成！共 {len(collected)} 个优选 IP，耗时 {elapsed}s")
    print(f"  测试轮次: {round_num} | 累计测试: {len(seen_ips)} 个 "
          f"(HK/JP/SG {cnt_pref} / 其它 {cnt_other} / cidr {cnt_cidr})")
    print(f"  ASN 黑名单累计过滤: {total_asn_blocked} 个 IP")
    print("📄 输出: generated_ips.txt, IPlist.txt, IPlist-Pro.txt, Ranking.txt")
    print(f"{'='*60}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        import traceback
        print(f"未捕获异常: {e}")
        traceback.print_exc()
        sys.exit(1)