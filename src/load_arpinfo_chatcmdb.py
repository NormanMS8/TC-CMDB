"""把「ArProHostInfo_YYYYMMDD.xlsx」（ARP/交換器探索）載入 ChatCMDB。

這份是網路探索遙測（IP/MAC/交換器/上線狀態），多數列沒有主機名，
不是乾淨資產。在 ChatCMDB 以「被探索到的組態項」表示，方便和 TCCMDB 的
cmdb.arp_discovery 對照兩個資料庫的適用性：

  每筆 (有 IP 者) = CMDB.CI（CIClass 1 Configuration Item，低信心）
    + CMDB.Server 子表（僅存 IPAddress / IPv6，讓 IP 可查詢）
    + CMDB.CIDataSource（DataSource='ARPHOST_XLSX'，ExternalID=IP）
  MAC / 交換器 / 網卡廠商 / 上線狀態 記在 CI.Description。

以 ExternalID(IP) 去重、以自己的 DataSource 為界，可 --reset 清掉重灌。

用法：
  python src/load_arpinfo_chatcmdb.py                      # dry-run（預設）
  python src/load_arpinfo_chatcmdb.py --apply              # 實際寫入
  python src/load_arpinfo_chatcmdb.py --apply --reset      # 清掉本來源再重灌
"""
from __future__ import annotations

import argparse
import re
from collections import Counter
from pathlib import Path

import pandas as pd

from hostmatch import ips_of, guess_site
from chatcmdb_common import get_conn, s, purge_datasource

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_XLSX = ROOT / "ArProHostInfo_20260909141921.xlsx"
SOURCE_CODE = "ARPHOST_XLSX"
CLASS_CI = 1  # 既有 CMDB.CIClass：Configuration Item（通用）


def clean_mac(v) -> str:
    m = re.search(r"[0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5}", s(v))
    return m.group(0).upper().replace("-", ":") if m else ""


def build_plan(xlsx: Path):
    df = pd.read_excel(xlsx, sheet_name=0, dtype=str)
    plan, seen, skip = [], set(), 0
    for _, r in df.iterrows():
        ip = ips_of(r.get("IP", ""))
        ip = ip[0] if ip else ""
        mac = clean_mac(r.get("MAC", ""))
        ext = ip or mac
        if not ext or ext in seen:
            if not ext:
                skip += 1
            continue
        seen.add(ext)

        probe = s(r.get("ProbeName", ""))
        switch = s(r.get("SwitchName", ""))
        switch_ip = s(r.get("SwitchIP", ""))
        nic = s(r.get("NicVendor", ""))
        online = s(r.get("IsOnline", ""))
        last = s(r.get("LastOnLineTime", ""))
        ipv6 = s(r.get("IPv6Address", "")) or s(r.get("IPv6LocalAddress", ""))

        desc_parts = []
        if mac:
            desc_parts.append(f"MAC={mac}")
        if nic:
            desc_parts.append(f"NIC={nic}")
        if switch:
            desc_parts.append(f"Switch={switch}({switch_ip})")
        if online:
            desc_parts.append(f"Online={online}")
        if last:
            desc_parts.append(f"LastSeen={last}")
        if probe:
            desc_parts.append(f"Probe={probe}")
        desc = "; ".join(desc_parts)[:1000] or None

        name = ip or mac
        ci = {"CIName": name[:200], "CIClassID": CLASS_CI, "Environment": "Production",
              "LifecycleStatus": "Active", "Criticality": "Low",
              "OwnerOrganizationID": 1, "Description": desc}
        server = {"IPAddress": (ip or None), "IPv6Address": (ipv6[:100] or None)}
        plan.append({"ci": ci, "server": server, "external_id": ext,
                     "site": guess_site([ip] if ip else [])})
    return plan, {"無IP無MAC略過": skip}


def ensure_datasource(cur, apply) -> int | None:
    cur.execute("SELECT DataSourceID FROM CMDB.DataSource WHERE SourceCode=?", SOURCE_CODE)
    row = cur.fetchone()
    if row:
        return row[0]
    if not apply:
        return None
    cur.execute(
        "INSERT INTO CMDB.DataSource (SourceCode,SourceName,SourceType,Priority,Status,CreatedAt) "
        "OUTPUT INSERTED.DataSourceID VALUES (?,?,?,?,?,SYSUTCDATETIME())",
        SOURCE_CODE, "ARP/交換器探索 Excel", "DISCOVERY", 8, "Active")
    return cur.fetchone()[0]


def get_loaded_external_ids(cur, ds_id):
    if ds_id is None:
        return set()
    cur.execute("SELECT ExternalID FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)
    return {row[0] for row in cur.fetchall() if row[0]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    ap.add_argument("--reset", action="store_true",
                    help="先清掉本 DataSource 既有資料再重灌（需搭配 --apply）")
    ap.add_argument("--file", help="來源 xlsx（預設 ArProHostInfo_20260909141921.xlsx）")
    args = ap.parse_args()
    apply = args.apply
    xlsx = Path(args.file) if args.file else DEFAULT_XLSX
    if not xlsx.is_absolute():
        xlsx = ROOT / xlsx
    if not xlsx.exists():
        raise SystemExit(f"找不到檔案：{xlsx}")

    plan, skips = build_plan(xlsx)
    sites = Counter(p["site"] for p in plan)

    cn = get_conn(); cur = cn.cursor()
    ds_id = ensure_datasource(cur, apply)
    if args.reset and apply and ds_id is not None:
        st = purge_datasource(cur, ds_id)
        cn.commit()
        print(f"[reset] 已清空 DataSource '{SOURCE_CODE}'：{st}")
    already = get_loaded_external_ids(cur, ds_id)
    todo = [p for p in plan if p["external_id"] not in already]

    print(f"=== {'APPLY' if apply else 'DRY-RUN'}  來源:{xlsx.name} ===")
    print(f"計畫 CI（探索主機）數：{len(plan)}")
    print(f"略過：{skips}")
    print(f"DataSource '{SOURCE_CODE}' ID={ds_id}；既有 ExternalID：{len(already)}；待寫入：{len(todo)}")
    print(f"site 分布：{dict(sites)}")
    print("\n--- 樣本（前 8）---")
    for p in todo[:8]:
        print(f"  {p['ci']['CIName']:<18} {p['site']:<22} {p['ci']['Description']}")

    if not apply:
        print("\n(dry-run：未寫入任何資料。加 --apply 才會寫入。)")
        cn.rollback(); cn.close()
        return

    n_ci = n_sub = 0
    for p in todo:
        ci = dict(p["ci"])
        cols = [k for k, v in ci.items() if v is not None]
        cur.execute(
            f"INSERT INTO CMDB.CI ({','.join(cols)},CreatedAt) "
            f"OUTPUT INSERTED.CIID VALUES ({','.join('?' for _ in cols)},SYSUTCDATETIME())",
            *[ci[k] for k in cols])
        ci_id = cur.fetchone()[0]; n_ci += 1

        sub = {"CIID": ci_id, **{k: v for k, v in p["server"].items() if v is not None}}
        scols = list(sub.keys())
        if len(scols) > 1:  # 至少要有 IP 才建 Server 子表
            cur.execute(
                f"INSERT INTO CMDB.Server ({','.join(scols)},CreatedAt) "
                f"VALUES ({','.join('?' for _ in scols)},SYSUTCDATETIME())",
                *[sub[k] for k in scols])
            n_sub += 1

        cur.execute(
            "INSERT INTO CMDB.CIDataSource (CIID,DataSourceID,ExternalID,FirstSeenAt,LastSeenAt,"
            "ConfidenceScore,IsPrimarySource,CreatedAt) "
            "VALUES (?,?,?,SYSUTCDATETIME(),SYSUTCDATETIME(),?,?,SYSUTCDATETIME())",
            ci_id, ds_id, p["external_id"], 60, 0)

    cn.commit()
    print(f"\n完成寫入：CI={n_ci}, Server 子表={n_sub}（DataSource={SOURCE_CODE}）")
    cn.close()


if __name__ == "__main__":
    main()
