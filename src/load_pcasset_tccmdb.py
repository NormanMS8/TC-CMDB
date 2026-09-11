"""把「電腦資產(YYYYMMDD).xlsx」（神網端點盤點）載入 TCCMDB 成資產參考表。

TCCMDB 走「輕量 host-match 骨幹 + 以 ci_id 掛接的來源表」路線（與 cmdb.security_incident、
cmdb.arp_discovery 同一模式）。這裡把端點清單建成 cmdb.pc_asset，並以
標準化主機名 → 其次 IP 對回既有 cmdb.ci：
  - matched_ci_id 有值 → 此端點已對應到 CI 骨幹上的資產
  - matched_ci_id 為空 → 骨幹未收（潛在待盤點端點）

可重跑（if_exists='replace'）。需先跑過 build_cmdb_model.py（要有 cmdb.ci / cmdb.ci_alias）。

用法：
  python src/load_pcasset_tccmdb.py
  python src/load_pcasset_tccmdb.py --file "電腦資產(20260910).xlsx"
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf
from hostmatch import norm_host, ips_of, guess_site

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_XLSX = ROOT / "電腦資產(20260910).xlsx"


def s(v) -> str:
    v = str(v).strip()
    return "" if v.lower() in ("nan", "nat", "none") else v


def first_line(v) -> str:
    return s(v).splitlines()[0].strip() if s(v) else ""


def to_int(v):
    m = re.search(r"\d+", s(v))
    return int(m.group(0)) if m else None


def parse_mem_gb(v):
    m = re.search(r"(\d+(?:\.\d+)?)\s*(TB|GB|MB)", s(v), re.I)
    if not m:
        return None
    val = float(m.group(1)); unit = m.group(2).upper()
    if unit == "TB":
        return int(val * 1024)
    if unit == "MB":
        return int(val / 1024) or 1
    return int(val)


def clean_mac(v) -> str:
    m = re.search(r"[0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5}", s(v))
    return m.group(0).upper().replace("-", ":") if m else ""


def col(df, *keys):
    for c in df.columns:
        if any(k in str(c) for k in keys):
            return c
    return None


def load_indexes(engine, core: str):
    """回傳 (mk->(ci_id,ci_name), ip->(ci_id,ci_name))，供對回 cmdb.ci。"""
    mk_idx, ip_idx = {}, {}
    with engine.connect() as cn:
        for r in cn.execute(text(f"SELECT ci_id, ci_name, match_key FROM [{core}].[ci]")):
            if r.match_key:
                mk_idx.setdefault(r.match_key, (r.ci_id, r.ci_name))
        q = text(f"SELECT a.alias AS ip, a.ci_id, c.ci_name FROM [{core}].[ci_alias] a "
                 f"JOIN [{core}].[ci] c ON c.ci_id=a.ci_id WHERE a.alias_type='ip'")
        for r in cn.execute(q):
            ip_idx.setdefault(r.ip, (r.ci_id, r.ci_name))
    return mk_idx, ip_idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", help="來源 xlsx（預設 電腦資產(20260910).xlsx）")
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
    mk_idx, ip_idx = load_indexes(engine, core)
    print(f"cmdb.ci：{len(mk_idx)} 個 match_key、{len(ip_idx)} 個 IP 別名，供對回")

    df = pd.read_excel(xlsx, sheet_name=0, dtype=str)
    c = {k: col(df, *v) for k, v in {
        "host": ("電腦名稱",), "dept": ("完整部門", "部門名稱"), "login": ("登入者",),
        "keeper": ("保管人",), "ip": ("IP位址",), "extip": ("外部網路IP",),
        "mac": ("MAC",), "domain": ("網域",), "os": ("作業系統",), "osver": ("作業系統版本",),
        "ostype": ("作業系統類型",), "osdesc": ("作業系統描述",), "mb": ("主機板",),
        "mbvendor": ("主機板製造商",), "mbserial": ("主機板序號",), "cpu": ("CPU",),
        "cores": ("CPU核心數",), "cpucnt": ("CPU數量",), "mem": ("記憶體",), "disk": ("磁碟容量",),
        "prop": ("財產編號",), "chassis": ("機殼序號",), "loc": ("放置地點",),
        "pctype": ("電腦類型",), "online": ("連線狀態",), "agent": ("神網Client版本",),
        "build": ("建立日期",), "report": ("資產回報時間",),
    }.items()}

    rows = []
    for i, r in df.iterrows():
        def g(key):
            cc = c.get(key)
            return s(r[cc]) if cc else ""

        host = g("host")
        if not host:
            continue
        mk = norm_host(host)
        ip = ips_of(g("ip"))[0] if ips_of(g("ip")) else ""
        login = g("login")
        owner = g("keeper") or (login.split("\\")[-1] if "\\" in login else login)

        matched, match_by = None, None
        if mk and mk in mk_idx:
            matched, match_by = mk_idx[mk], "hostname"
        elif ip and ip in ip_idx:
            matched, match_by = ip_idx[ip], "ip"

        rows.append({
            "computer_name": host, "match_key": mk,
            "department": g("dept"), "login_user": login, "owner": owner,
            "ip": ip, "ext_ip": (ips_of(g("extip"))[0] if ips_of(g("extip")) else ""),
            "mac": clean_mac(g("mac")), "domain": g("domain"),
            "os": first_line(g("os")), "os_version": g("osver"), "os_type": g("ostype"),
            "os_desc": g("osdesc"),
            "motherboard": first_line(g("mb")), "mb_vendor": first_line(g("mbvendor")),
            "mb_serial": g("mbserial"), "chassis_serial": g("chassis"),
            "cpu": first_line(g("cpu")), "cpu_count": to_int(g("cpucnt")),
            "cpu_cores": to_int(g("cores")),
            "memory": g("mem"), "memory_gb": parse_mem_gb(g("mem")), "disk": g("disk"),
            "property_no": g("prop"), "location": g("loc"), "pc_type": g("pctype"),
            "online": g("online"), "agent_version": g("agent"),
            "build_date": g("build"), "report_time": g("report"),
            "site": guess_site([ip] if ip else [], host),
            "match_status": "MATCHED" if matched else "UNMATCHED",
            "match_by": match_by,
            "matched_ci_id": matched[0] if matched else None,
            "matched_ci_name": matched[1] if matched else None,
            "_source_file": xlsx.name, "_row_num": i + 1,
        })

    out = pd.DataFrame(rows)
    out["matched_ci_id"] = out["matched_ci_id"].astype("Int64")
    out["cpu_count"] = out["cpu_count"].astype("Int64")
    out["cpu_cores"] = out["cpu_cores"].astype("Int64")
    out["memory_gb"] = out["memory_gb"].astype("Int64")
    out.to_sql("pc_asset", engine, schema=core, if_exists="replace",
               index=False, chunksize=1000)

    n = len(out)
    n_match = int((out["match_status"] == "MATCHED").sum())
    by = out[out["match_status"] == "MATCHED"]["match_by"].value_counts().to_dict()
    print(f"\n完成！[{core}].[pc_asset]  {n} 列")
    print(f"  對回既有 CI（MATCHED）：{n_match}（依 {by}）")
    print(f"  未對回（UNMATCHED，骨幹未收）：{n - n_match}")
    print("  各 site 分布：")
    for site, cnt in out["site"].value_counts().items():
        print(f"    {site}: {cnt}")
    engine.dispose()


if __name__ == "__main__":
    main()
