"""主機名稱 / IP 比對的共用工具（build_cmdb_model 與 reconnect 都用這支）。

設計重點：
  - norm_host()：只剝「已知網域尾」，不亂砍短名，避免不同場域同短名被誤併。
  - ips_of()：從任意字串抓出所有 IPv4（事件欄位常一格塞多個 IP）。
  - guess_site()：依 IP 網段 / 主機名 site-code 粗判所屬場域，供孤兒待盤點分類。
  - classify_orphan()：區分「我方待盤點資產」與「境外/外部 IP」，後者不當資產。
"""
from __future__ import annotations

import ipaddress
import re

# IPv4（抓取用，不做嚴格範圍檢查；fullmatch 版另判「整格就是一個 IP」）
_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# 已知網域尾（長的排前面，只剝一次）。新增網域只要往這裡加。
KNOWN_SUFFIXES = [
    ".tcloud.freeway.gov.tw",
    ".cloud.freeway.gov.tw",
    ".freeway.gov.tw",
    ".tcloud.freeway.local",
    ".freeway.local",
    ".idm.athena.local",
    ".athena.local",
    ".s_expressway.gov",
]

# 我方對外 Public IP 網段（屬於資產，需待盤點，非境外攻擊者）
OUR_PUBLIC_PREFIXES = ("61.60.107.", "210.241.63.")

# IP 網段 → 場域標籤（依實際資料歸納）
_SITE_BY_PREFIX = [
    ("10.105.", "中央雲-北區(CLNO)"),
    ("10.104.", "中央雲-台北(VDI/DMZ)"),
    ("10.119.", "中央雲-坪林"),
    ("10.125.", "中央雲-台中"),
    ("10.145.", "中央雲-台南"),
    ("10.50.", "高公局本部(10.50)"),
    ("10.51.", "高公局本部(10.51)"),
    ("10.52.", "分局(10.52)"),
    ("10.27.", "SOC/ATHENA(10.27)"),
    ("172.16.", "內部(172.16)"),
    ("61.60.107.", "我方Public-北區(61.60.107)"),
    ("210.241.63.", "我方Public-中區(210.241.63)"),
]

_SITE_CODES = ("A00", "B00", "C00", "D00", "G00", "N00")


def is_ip(v) -> bool:
    """整個字串就是一個 IPv4。"""
    return bool(_IP_RE.fullmatch(str(v).strip()))


def ips_of(v) -> list[str]:
    """抓出字串內所有 IPv4（保序、去重）。"""
    seen, out = set(), []
    for ip in _IP_RE.findall(str(v)):
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def norm_host(v) -> str:
    """標準化主機名稱成比對鍵 match_key：
    小寫 → 去『已知網域尾』(只剝一次) → 去結尾 '$'。純 IP 則原樣保留。
    """
    s = str(v).strip().lower()
    if not s or s == "nan":
        return ""
    if is_ip(s):
        return s
    for suf in KNOWN_SUFFIXES:
        if s.endswith(suf):
            s = s[: -len(suf)]
            break
    return s.rstrip("$").strip()


def alias_type_of(raw: str) -> str:
    """判斷一個原始寫法屬於哪種別名型別。"""
    s = str(raw).strip()
    if is_ip(s):
        return "ip"
    if s.endswith("$"):
        return "ad"
    if "." in s:
        return "fqdn"
    return "hostname"


def _is_private(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def is_asset_ip(ip: str) -> bool:
    """這個 IP 是否『可能是我方資產』：RFC1918 內網，或我方 Public 網段。"""
    if not ip:
        return False
    if ip.startswith(OUR_PUBLIC_PREFIXES):
        return True
    return _is_private(ip)


def guess_site(ips, name: str = "") -> str:
    """依 IP 網段 / 主機名 site-code 粗判所屬場域。"""
    for ip in ips:
        for pre, lab in _SITE_BY_PREFIX:
            if ip.startswith(pre):
                return lab
    n = str(name).upper()
    for code in _SITE_CODES:
        if n.startswith(code):
            return f"本部/分局(site={code})"
    if any(not is_asset_ip(ip) for ip in ips):
        return "外部/境外IP"
    return "未知(僅名稱,待查)"


def classify_orphan(ips, role: str) -> str:
    """孤兒 CI 的型別：
    - EXTERNAL：帶外部(非我方/非內網) IP 的來源端 → 視為外部/攻擊者，不列入資產盤點。
    - DISCOVERED：其餘（我方看得到、清單未收的資產）→ 需待盤點。
    """
    if ips and all(not is_asset_ip(ip) for ip in ips):
        return "EXTERNAL"
    return "DISCOVERED"
