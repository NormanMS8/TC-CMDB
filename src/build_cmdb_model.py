"""從 staging（stg.*）建出正規化的 CMDB 核心模型（cmdb.*），避免關係斷裂。

策略（已用真實資料驗證）：
  1. 以「關係表」自帶的穩定 Source_CI_ID/Target_CI_ID 當主鍵，種下第一批 CI。
  2. 併入 Excel 各清單表的『主機名稱』；比對鍵 match_key = 標準化後的主機名。
  3. 資安事件表的主機（來源/目標/設備/HostName）對回 CI；
     對不到的主機「自動補建」成 discovered CI，確保沒有孤兒。
  4. 產出 cmdb.ci / cmdb.ci_alias / cmdb.ci_relationship / cmdb.security_incident。
  5. 之後執行 sql/04_add_constraints.sql 建 PK/FK，SSMS 才畫得出關聯圖。

用法：
  python src/import_data.py          # 先匯入 staging
  python src/build_cmdb_model.py     # 再建核心模型
  # 最後在 SSMS 執行 sql/04_add_constraints.sql
"""
from __future__ import annotations

import re
import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf

# ---- 主機名稱標準化：把 FQDN / AD$ / 大小寫 / 空白 統一，避免同機被拆成多筆 ----
_DOMAIN_SUFFIX = re.compile(
    r"\.(freeway\.gov\.tw|tcloud\.freeway\.local|s_expressway\.gov|"
    r"idm\.athena\.local|athena\.local|cloud|local|gov|tw|com)$"
)


def norm_host(v) -> str:
    s = str(v).strip().lower()
    if not s or s == "nan":
        return ""
    s = _DOMAIN_SUFFIX.sub("", s)
    return s.rstrip("$")


def is_ip(v) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", str(v).strip()))


def list_stg_tables(engine, schema) -> list[str]:
    with engine.connect() as c:
        rows = c.execute(
            text(
                "SELECT table_name FROM INFORMATION_SCHEMA.TABLES "
                "WHERE table_schema = :s AND table_type='BASE TABLE'"
            ),
            {"s": schema},
        ).fetchall()
    return [r[0] for r in rows]


def read_tbl(engine, schema, name) -> pd.DataFrame:
    return pd.read_sql(f"SELECT * FROM [{schema}].[{name}]", engine, dtype=str)


def find_col(df, *keywords):
    for c in df.columns:
        if any(k in str(c) for k in keywords):
            return c
    return None


def main():
    conf = load_conf()
    stg, core = conf["staging_schema"], conf["core_schema"]
    engine = get_engine()
    ensure_schema(engine, core)

    tables = list_stg_tables(engine, stg)
    print("staging 表：", tables)

    # 分類各 staging 表
    rel_tbls, inv_tbls, inc_tbls = [], [], []
    for t in tables:
        cols = list(read_tbl(engine, stg, t).columns)
        colset = set(cols)
        if {"Source_CI_ID", "Target_CI_ID"} <= colset:
            rel_tbls.append(t)
        elif any("主機名稱" in str(c) for c in cols) and "OID" in colset:
            inc_tbls.append(t)      # 資安事件
        elif any("主機名稱" in str(c) for c in cols):
            inv_tbls.append(t)      # 資產清單
    print(f"關係表：{rel_tbls}\n清單表：{inv_tbls}\n資安事件表：{inc_tbls}")

    ci: dict[str, dict] = {}     # match_key -> ci row
    alias: dict[str, str] = {}   # raw/normalized -> match_key
    inv_seq = disc_seq = 0

    def upsert_ci(business_key, name, source, ci_type=None):
        mk = norm_host(name)
        if not mk:
            return None
        if mk not in ci:
            ci[mk] = {
                "business_key": business_key,
                "ci_name": str(name).strip(),
                "match_key": mk,
                "ci_type": ci_type,
                "source_ref": source,
            }
        alias[mk] = mk
        return mk

    # 1) 關係表 → 種 CI（穩定 CI_ID）
    rel_rows = []
    for t in rel_tbls:
        df = read_tbl(engine, stg, t)
        for _, r in df.iterrows():
            upsert_ci(r["Source_CI_ID"], r["Source_CI_Name"], f"{stg}.{t}")
            upsert_ci(r["Target_CI_ID"], r["Target_CI_Name"], f"{stg}.{t}")
            rel_rows.append(r)
    print(f"關係表種下 CI：{len(ci)}")

    # 2) 併入清單表主機
    for t in inv_tbls:
        df = read_tbl(engine, stg, t)
        hc = find_col(df, "主機名稱")
        if not hc:
            continue
        for _, r in df.iterrows():
            mk = norm_host(r[hc])
            if not mk:
                continue
            if mk not in ci:
                inv_seq += 1
                ci[mk] = {
                    "business_key": f"CI-INV-{inv_seq:04d}",
                    "ci_name": str(r[hc]).strip(),
                    "match_key": mk,
                    "ci_type": None,
                    "source_ref": f"{stg}.{t}",
                }
            alias[mk] = mk
    print(f"併入清單後 CI：{len(ci)}")

    # 3) 資安事件對應 + 補建 discovered CI，並存事件表
    inc_rows = []
    for t in inc_tbls:
        df = read_tbl(engine, stg, t)
        c_src = find_col(df, "來源主機名稱")
        c_tgt = find_col(df, "目標主機名稱")
        c_dev = find_col(df, "設備主機名稱")
        c_host = find_col(df, "HostName")
        c_ticket = find_col(df, "單號")
        c_risk = find_col(df, "風險等級")
        c_cat = find_col(df, "通報類別")
        c_name = find_col(df, "通報名稱")
        c_time = find_col(df, "Arcsight發生時間", "發佈日期")

        def resolve(*vals):
            for v in vals:
                mk = norm_host(v)
                if mk and mk in ci:
                    return ci[mk]["business_key"]
            # 補建 discovered CI（用第一個非空值）
            for v in vals:
                mk = norm_host(v)
                if mk:
                    nonlocal disc_seq
                    disc_seq += 1
                    ci[mk] = {
                        "business_key": f"CI-DISC-{disc_seq:04d}",
                        "ci_name": str(v).strip(),
                        "match_key": mk,
                        "ci_type": "DISCOVERED",
                        "source_ref": f"{stg}.{t}",
                    }
                    alias[mk] = mk
                    return ci[mk]["business_key"]
            return None

        for _, r in df.iterrows():
            src_bk = resolve(r.get(c_src, ""))
            tgt_bk = resolve(r.get(c_tgt, ""), r.get(c_host, ""), r.get(c_dev, ""))
            inc_rows.append({
                "ticket_no": r.get(c_ticket, ""),
                "source_ci_bk": src_bk,
                "target_ci_bk": tgt_bk,
                "risk_level": r.get(c_risk, ""),
                "category": r.get(c_cat, ""),
                "title": r.get(c_name, ""),
                "event_time": r.get(c_time, ""),
                "source_ref": f"{stg}.{t}",
            })
    print(f"補建 discovered 後 CI：{len(ci)}；資安事件：{len(inc_rows)} 筆")

    # ---- 組成 DataFrame 並指派代理鍵 ci_id ----
    ci_df = pd.DataFrame(list(ci.values()))
    ci_df.insert(0, "ci_id", range(1, len(ci_df) + 1))
    bk2id = dict(zip(ci_df["business_key"], ci_df["ci_id"]))

    # ci_alias：所有原始寫法 → ci_id（之後可再擴充 IP/FQDN 別名）
    alias_rows = [{"alias": mk, "ci_id": bk2id[ci[mk]["business_key"]]} for mk in ci]
    alias_df = pd.DataFrame(alias_rows)

    # 關係表
    rdf = pd.DataFrame(rel_rows)
    rel_out = pd.DataFrame({
        "parent_ci_id": [bk2id.get(norm_and_id(r["Source_CI_Name"], ci, bk2id)) for _, r in rdf.iterrows()],
        "child_ci_id":  [bk2id.get(norm_and_id(r["Target_CI_Name"], ci, bk2id)) for _, r in rdf.iterrows()],
        "rel_type": rdf["Relationship_Type"],
        "port_info": rdf.get("Port_Info", ""),
        "note": rdf.get("Description", ""),
    }).dropna(subset=["parent_ci_id", "child_ci_id"])

    # 資安事件表
    inc_df = pd.DataFrame(inc_rows)
    inc_df["source_ci_id"] = inc_df["source_ci_bk"].map(bk2id)
    inc_df["target_ci_id"] = inc_df["target_ci_bk"].map(bk2id)
    inc_df = inc_df.drop(columns=["source_ci_bk", "target_ci_bk"])

    # id 欄位轉可空整數（Int64），避免 NaN 讓欄位變 float 而無法建 FK
    for col in ("parent_ci_id", "child_ci_id"):
        rel_out[col] = rel_out[col].astype("Int64")
    for col in ("source_ci_id", "target_ci_id"):
        inc_df[col] = inc_df[col].astype("Int64")
    alias_df["ci_id"] = alias_df["ci_id"].astype("Int64")

    # ---- 寫回資料庫 ----
    ci_df.to_sql("ci", engine, schema=core, if_exists="replace", index=False)
    alias_df.to_sql("ci_alias", engine, schema=core, if_exists="replace", index=False)
    rel_out.to_sql("ci_relationship", engine, schema=core, if_exists="replace", index=False)
    inc_df.to_sql("security_incident", engine, schema=core, if_exists="replace", index=False)

    print(f"\n完成！cmdb.ci={len(ci_df)}, ci_alias={len(alias_df)}, "
          f"ci_relationship={len(rel_out)}, security_incident={len(inc_df)}")
    print("下一步：在 SSMS 執行 sql/04_add_constraints.sql 建立 PK/FK，再拉資料庫圖表。")
    engine.dispose()


def norm_and_id(name, ci, bk2id):
    mk = norm_host(name)
    return ci[mk]["business_key"] if mk in ci else None


if __name__ == "__main__":
    main()
