"""把「ArProHostInfo_YYYYMMDD.xlsx」（ARP/交換器探索）載入 TCCMDB 成探索參考表。

這份不是乾淨的資產清單，而是「探測到的 (IP, MAC, 交換器, 上線狀態)」網路探索遙測，
多數列沒有主機名稱。因此不硬塞成資產 CI，而是建成一張參考表 cmdb.arp_discovery，
並以 IP 對回既有 cmdb.ci（透過 cmdb.ci_alias 的 ip 別名）：
  - MATCHED   ：此 IP 已對應到已知 CI（附 matched_ci_id / matched_ci_name）
  - UNMATCHED ：探測看得到、CI 清單未收 → 潛在待盤點端點（依 IP 網段粗判 site）

可重跑（if_exists='replace'）。需先跑過 build_cmdb_model.py（要有 cmdb.ci / cmdb.ci_alias）。

用法：
  python src/load_arpinfo.py
  python src/load_arpinfo.py --file "ArProHostInfo_20260909141921.xlsx"
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf
from hostmatch import ips_of, guess_site, is_asset_ip

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_XLSX = ROOT / "ArProHostInfo_20260909141921.xlsx"


def s(v) -> str:
    v = str(v).strip()
    return "" if v.lower() in ("nan", "nat", "none") else v


def clean_mac(v) -> str:
    m = re.search(r"[0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5}", s(v))
    return m.group(0).upper().replace("-", ":") if m else ""


def load_ip_index(engine, core: str):
    """從 cmdb.ci_alias（ip 別名）建 ip -> (ci_id, ci_name) 索引。"""
    q = text(
        f"SELECT a.alias AS ip, a.ci_id, c.ci_name "
        f"FROM [{core}].[ci_alias] a "
        f"JOIN [{core}].[ci] c ON c.ci_id = a.ci_id "
        f"WHERE a.alias_type = 'ip'"
    )
    idx = {}
    with engine.connect() as cn:
        for r in cn.execute(q):
            idx.setdefault(r.ip, (r.ci_id, r.ci_name))
    return idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", help="來源 xlsx（預設 ArProHostInfo_20260909141921.xlsx）")
    args = ap.parse_args()
    xlsx = Path(args.file) if args.file else DEFAULT_XLSX
    if not xlsx.is_absolute():
        xlsx = ROOT / xlsx
    if not xlsx.exists():
        raise SystemExit(f"找不到檔案：{xlsx}")

    conf = load_conf()
    core = conf["core_schema"]
    engine = get_engine()
    ensure_schema(engine, core)

    ip_idx = load_ip_index(engine, core)
    print(f"cmdb.ci_alias 內 IP 別名：{len(ip_idx)} 筆，供對回")

    df = pd.read_excel(xlsx, sheet_name=0, dtype=str)
    rows = []
    for i, r in df.iterrows():
        ip = ips_of(r.get("IP", ""))
        ip = ip[0] if ip else ""
        mac = clean_mac(r.get("MAC", ""))
        matched = ip_idx.get(ip)
        rows.append({
            "probe_name": s(r.get("ProbeName", "")),
            "ip": ip,
            "mac": mac,
            "ip_registered": s(r.get("IpRegistered", "")),
            "mac_registered": s(r.get("MacRegistered", "")),
            "is_online": s(r.get("IsOnline", "")),
            "last_online_time": s(r.get("LastOnLineTime", "")),
            "nic_vendor": s(r.get("NicVendor", "")),
            "ipv6_address": s(r.get("IPv6Address", "")),
            "ipv6_local_address": s(r.get("IPv6LocalAddress", "")),
            "switch_ip": s(r.get("SwitchIP", "")),
            "switch_name": s(r.get("SwitchName", "")),
            "site": guess_site([ip] if ip else []),
            "is_asset_ip": bool(ip and is_asset_ip(ip)),
            "match_status": "MATCHED" if matched else "UNMATCHED",
            "matched_ci_id": matched[0] if matched else None,
            "matched_ci_name": matched[1] if matched else None,
            "_source_file": xlsx.name,
            "_row_num": i + 1,
        })

    out = pd.DataFrame(rows)
    out["matched_ci_id"] = out["matched_ci_id"].astype("Int64")
    out.to_sql("arp_discovery", engine, schema=core, if_exists="replace",
               index=False, chunksize=1000)

    n = len(out)
    n_match = int((out["match_status"] == "MATCHED").sum())
    n_online = int((out["is_online"].str.lower() == "true").sum())
    n_unmatched_asset = int(((out["match_status"] == "UNMATCHED") & out["is_asset_ip"]).sum())
    print(f"\n完成！[{core}].[arp_discovery]  {n} 列")
    print(f"  對回已知 CI（MATCHED）：{n_match}")
    print(f"  未對回（UNMATCHED）：{n - n_match}（其中屬我方網段、可能待盤點：{n_unmatched_asset}）")
    print(f"  上線中（IsOnline=True）：{n_online}")
    print("  各 site 分布：")
    for site, cnt in out["site"].value_counts().items():
        print(f"    {site}: {cnt}")
    engine.dispose()


if __name__ == "__main__":
    main()
