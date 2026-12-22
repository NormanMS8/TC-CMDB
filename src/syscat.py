"""解析『系統別』分類清單（docs/系統別_YYYYMMDD-nonLock.xlsx），供兩庫 loader 共用。

來源是 ArPro探索＋電腦資產＋配置表三來源比對後的主機清單（出現於欄標示命中哪幾個
來源），新增二欄：
  系統別          內部歸類（如「中央雲」「EMM」），可能逗號多值（如「EMM,MCNS」）
  TISAC_F202_Code 系統別對應到 Google 表 TISAC_A0101~A0108 分頁代碼的查表結果，
                   不是獨立值：中央雲→A0105、EMM→A0107、EMS→A0107、MCNS→A0108…

特例值（系統別欄）：
  'no'    → PENDING：尚待判定，之後補值，先留列稽核
  '不存在' → DELETED：軟刪除，deleted_at 固定填 DELETED_SENTINEL，留列稽核
其餘為 ACTIVE，逗號展開成 (category, code) 配對供 *_map 表使用；配對依原始逗號
順序對齊（實測資料：EMM,MCNS → A0107,A0108 即為一一對應）。
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from hostmatch import norm_host, ips_of

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_XLSX = ROOT / "docs" / "系統別_20260929-nonLock.xlsx"
DELETED_SENTINEL = "2000-01-01"

_COL_MAP = {
    "出現於": "appear_in", "配置.設備用途": "device_purpose",
    "系統別": "system_category_raw", "TISAC_F202_Code": "tisac_f202_code_raw",
    "資產.電腦名稱": "asset_computer_name", "配置.主機名稱": "config_hostname",
    "ArP.IP": "arp_ip", "資產.IP位址": "asset_ip", "配置.管理IP": "config_mgmt_ip",
    "Fixed_IP": "fixed_ip", "資產.登入名稱": "asset_login", "配置.網路區域": "network_zone",
}


def s(v) -> str:
    v = str(v).strip()
    return "" if v.lower() in ("nan", "nat", "none") else v


def split_multi(v: str) -> list[str]:
    return [t.strip() for t in s(v).split(",") if t.strip()]


def record_status_of(system_category_raw: str) -> tuple[str, str | None]:
    """系統別原始值 → (record_status, deleted_at)。"""
    v = s(system_category_raw)
    if v == "不存在":
        return "DELETED", DELETED_SENTINEL
    if v == "no":
        return "PENDING", None
    return "ACTIVE", None


def pair_categories(system_category_raw: str, tisac_f202_code_raw: str) -> list[tuple[str, str | None]]:
    """把系統別/TISAC_F202_Code 逗號展開成配對（僅供 ACTIVE 列呼叫）。"""
    cats = split_multi(system_category_raw)
    codes = split_multi(tisac_f202_code_raw)
    pairs = []
    for j, cat in enumerate(cats):
        if j < len(codes):
            code = codes[j]
        elif len(codes) == 1:
            code = codes[0]
        else:
            code = None
        pairs.append((cat, code))
    return pairs


def load_rows(xlsx: Path = DEFAULT_XLSX) -> pd.DataFrame:
    """讀 xlsx → 每列一筆，含 record_status/deleted_at/match_key/ip_candidates/category_pairs。"""
    if not xlsx.exists():
        raise SystemExit(f"找不到檔案：{xlsx}")
    df = pd.read_excel(xlsx, sheet_name=0, dtype=str).rename(columns=_COL_MAP)
    for c in _COL_MAP.values():
        if c not in df.columns:
            df[c] = None

    rows = []
    for i, r in df.iterrows():
        host = s(r["config_hostname"]) or s(r["asset_computer_name"])
        mk = norm_host(host) if host else ""
        ip_candidates: list[str] = []
        for c in ("arp_ip", "asset_ip", "config_mgmt_ip"):
            ip_candidates += ips_of(s(r[c]))
        ip_candidates = list(dict.fromkeys(ip_candidates))  # 去重保序

        status, deleted_at = record_status_of(r["system_category_raw"])
        pairs = pair_categories(r["system_category_raw"], r["tisac_f202_code_raw"]) if status == "ACTIVE" else []

        rows.append({
            "row_num": i + 1,
            "appear_in": s(r["appear_in"]), "device_purpose": s(r["device_purpose"]),
            "system_category_raw": s(r["system_category_raw"]),
            "tisac_f202_code_raw": s(r["tisac_f202_code_raw"]),
            "asset_computer_name": s(r["asset_computer_name"]),
            "config_hostname": s(r["config_hostname"]),
            "arp_ip": s(r["arp_ip"]), "asset_ip": s(r["asset_ip"]),
            "config_mgmt_ip": s(r["config_mgmt_ip"]), "fixed_ip": s(r["fixed_ip"]),
            "asset_login": s(r["asset_login"]), "network_zone": s(r["network_zone"]),
            "host_raw": host, "match_key": mk, "ip_candidates": ip_candidates,
            "record_status": status, "deleted_at": deleted_at,
            "category_pairs": pairs,
        })
    return pd.DataFrame(rows)


def build_dict_rows(rows: pd.DataFrame) -> list[dict]:
    """從 ACTIVE 列彙整系統別→TISAC碼字典（去重，多值已展開）。"""
    seen: dict[str, dict] = {}
    for pairs in rows["category_pairs"]:
        for cat, code in pairs:
            if cat not in seen:
                seen[cat] = {
                    "category_code": cat, "tisac_f202_code": code,
                    "code_note": None if code else
                        "系統別暫無 TISAC 碼：可能屬 Google 表尚未同步的碼，或本身不需要碼（測試/任務性系統），待 Google 表確認",
                    "code_source": "XLSX_20260929",
                }
    return list(seen.values())


def resolve_match(match_key: str, ip_candidates: list[str], mk_idx: dict, ip_idx: dict):
    """依 match_key 優先、其次 IP 群，對回既有索引（值可為 ci_id 或 (ci_id, name)）。"""
    if match_key and match_key in mk_idx:
        return mk_idx[match_key], "hostname"
    for ip in ip_candidates:
        if ip in ip_idx:
            return ip_idx[ip], "ip"
    return None, None
