"""把『系統別』分類清單（docs/系統別_YYYYMMDD-nonLock.xlsx）載入 TCCMDB。

這份清單是既有三來源（ArPro探索/電腦資產/配置表）比對後的主機疊圖，新增系統別／
TISAC_F202_Code 二欄，屬於既有資產的「分類覆蓋層」，不是新資產來源，因此本 loader
只對回既有 cmdb.ci，不補建新 CI（比照 cmdb.pc_asset / cmdb.arp_discovery 的作法）。

落地三張表（比照 pc_asset 的來源表風格，可重跑 if_exists='replace'）：
  cmdb.system_category_dict      系統別→TISAC碼字典（持久保留，MERGE 只新增不覆蓋既有筆）
  cmdb.host_system_category      1 列 = xlsx 1 列，含 record_status/matched_ci_id
  cmdb.host_system_category_map  系統別/TISAC碼逗號展開後的配對（僅 ACTIVE 列）

record_status：
  ACTIVE  系統別為正常值
  PENDING 原始值='no'，尚待判定
  DELETED 原始值='不存在'，軟刪除，deleted_at 固定填 2000-01-01
PENDING/DELETED 兩者都保留列（稽核用），但不展開進 *_map。

用法：
  python src/load_syscat_tccmdb.py                # dry-run：只解析與統計，不寫入
  python src/load_syscat_tccmdb.py --apply        # 實際寫入 TCCMDB
  python src/load_syscat_tccmdb.py --apply --file "docs/系統別_20261001-nonLock.xlsx"
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf
import syscat


def load_indexes(engine, core: str):
    """回傳 (match_key->(ci_id,ci_name), ip->(ci_id,ci_name))，供對回 cmdb.ci。"""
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


def ensure_dict_table(engine, core: str):
    with engine.begin() as c:
        c.execute(text(f"""
IF OBJECT_ID('[{core}].[system_category_dict]','U') IS NULL
CREATE TABLE [{core}].[system_category_dict](
  category_code   NVARCHAR(100) NOT NULL PRIMARY KEY,
  category_name   NVARCHAR(200) NULL,
  tisac_f202_code NVARCHAR(50)  NULL,
  code_note       NVARCHAR(400) NULL,
  code_source     VARCHAR(20)   NULL,
  updated_at      DATETIME2 DEFAULT SYSDATETIME()
)"""))


def merge_dict(engine, core: str, dict_rows: list[dict]):
    """只新增字典裡沒有的系統別代碼，不覆蓋既有列（保留人工補的 category_name 等）。"""
    with engine.begin() as c:
        for d in dict_rows:
            c.execute(text(f"""
MERGE [{core}].[system_category_dict] AS t
USING (SELECT :code AS category_code) AS s
ON t.category_code = s.category_code
WHEN NOT MATCHED THEN
  INSERT(category_code, tisac_f202_code, code_note, code_source)
  VALUES(:code, :tisac, :note, :src);"""), {
                "code": d["category_code"], "tisac": d["tisac_f202_code"],
                "note": d["code_note"], "src": d["code_source"],
            })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    ap.add_argument("--file", help="來源 xlsx（預設 docs/系統別_20260929-nonLock.xlsx）")
    args = ap.parse_args()
    xlsx = Path(args.file) if args.file else syscat.DEFAULT_XLSX
    if not xlsx.is_absolute():
        xlsx = syscat.ROOT / xlsx

    print(f"[1/4] 解析 {xlsx.name} …")
    rows = syscat.load_rows(xlsx)
    dict_rows = syscat.build_dict_rows(rows)
    n_active = int((rows["record_status"] == "ACTIVE").sum())
    n_pending = int((rows["record_status"] == "PENDING").sum())
    n_deleted = int((rows["record_status"] == "DELETED").sum())
    print(f"  {len(rows)} 列：ACTIVE={n_active}、PENDING(no,待判定)={n_pending}、"
          f"DELETED(不存在,軟刪除)={n_deleted}")
    print(f"  系統別字典（去重）：{len(dict_rows)} 筆")

    conf = load_conf()
    core = conf["core_schema"]
    engine = get_engine()
    ensure_schema(engine, core)
    mk_idx, ip_idx = load_indexes(engine, core)
    print(f"[2/4] cmdb.ci：{len(mk_idx)} 個 match_key、{len(ip_idx)} 個 IP 別名，供對回")

    src_rows, map_rows = [], []
    for r in rows.itertuples(index=False):
        matched, match_by = syscat.resolve_match(r.match_key, r.ip_candidates, mk_idx, ip_idx)
        src_rows.append({
            "row_num": r.row_num, "appear_in": r.appear_in, "device_purpose": r.device_purpose,
            "system_category_raw": r.system_category_raw, "tisac_f202_code_raw": r.tisac_f202_code_raw,
            "asset_computer_name": r.asset_computer_name, "config_hostname": r.config_hostname,
            "arp_ip": r.arp_ip, "asset_ip": r.asset_ip, "config_mgmt_ip": r.config_mgmt_ip,
            "fixed_ip": r.fixed_ip, "asset_login": r.asset_login, "network_zone": r.network_zone,
            "host_raw": r.host_raw, "match_key": r.match_key,
            "record_status": r.record_status, "deleted_at": r.deleted_at,
            "match_status": "MATCHED" if matched else "UNMATCHED", "match_by": match_by,
            "matched_ci_id": matched[0] if matched else None,
            "matched_ci_name": matched[1] if matched else None,
            "_source_file": xlsx.name,
        })
        for cat, code in r.category_pairs:
            map_rows.append({"row_num": r.row_num, "system_category": cat, "tisac_f202_code": code})

    out = pd.DataFrame(src_rows)
    out["matched_ci_id"] = out["matched_ci_id"].astype("Int64")
    out["deleted_at"] = pd.to_datetime(out["deleted_at"]).dt.date
    map_out = pd.DataFrame(map_rows, columns=["row_num", "system_category", "tisac_f202_code"])

    n_match = int((out["match_status"] == "MATCHED").sum())
    by = out[out["match_status"] == "MATCHED"]["match_by"].value_counts().to_dict()
    print(f"[3/4] 對回既有 CI（MATCHED）：{n_match}/{len(out)}（依 {by}）；"
          f"未對回（UNMATCHED）：{len(out) - n_match}")

    if not args.apply:
        print("\n[dry-run] 未寫入。加 --apply 實際寫入。以下為樣本：")
        print(out.head(8)[["host_raw", "system_category_raw", "tisac_f202_code_raw",
                            "record_status", "match_status", "matched_ci_id"]].to_string(index=False))
        engine.dispose()
        return

    print(f"[4/4] 寫入 TCCMDB（{core}）…")
    ensure_dict_table(engine, core)
    merge_dict(engine, core, dict_rows)
    out.to_sql("host_system_category", engine, schema=core, if_exists="replace",
               index=False, chunksize=1000)
    map_out.to_sql("host_system_category_map", engine, schema=core, if_exists="replace",
                    index=False, chunksize=1000)
    with engine.begin() as c:
        c.execute(text(f"IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_hsc_matched_ci') "
                       f"CREATE INDEX IX_hsc_matched_ci ON [{core}].[host_system_category](matched_ci_id)"))
        c.execute(text(f"IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_hsc_map_row') "
                       f"CREATE INDEX IX_hsc_map_row ON [{core}].[host_system_category_map](row_num)"))

    print(f"完成！system_category_dict={len(dict_rows)}（新增部分）、"
          f"host_system_category={len(out)}、host_system_category_map={len(map_out)}")
    engine.dispose()


if __name__ == "__main__":
    main()
