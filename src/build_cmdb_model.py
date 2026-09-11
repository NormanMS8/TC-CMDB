"""從 staging（stg.*）建出正規化的 CMDB 核心模型（cmdb.*），避免關係斷裂。

策略（已用真實資料驗證，數字見 docs/資料串連建議.md）：
  1. 以「關係表」自帶的穩定 CI_ID 當商業鍵，種下第一批 CI。
  2. 併入 Excel 各清單表主機 + NotebookLM 產出的 cmdb-ci-inventory.csv（帶 IP）。
     → 三者的主機名稱經 norm_host() 標準化成 match_key 收斂；IP 建成別名索引 ip2mk。
  3. 資安事件的三個實體『各自』對回 CI（重點！）：
       來源主機 ↔ 來源主機IP、目標主機 ↔ 目標主機IP、設備(sensor) ↔ 設備主機IP。
     先比名稱，再比同列對應 IP；仍對不到才補建：
       - 帶外部/境外 IP 的來源 → EXTERNAL（外部攻擊者，不列資產盤點）
       - 其餘 → DISCOVERED（我方看得到、清單未收 → 待盤點）
     並標上 site（依 IP 網段/site-code 粗判）。
  4. 產出 cmdb.ci / ci_alias / ci_relationship / security_incident / unmatched_host，
     另輸出 docs/待盤點清單.csv 供補登。
  5. 之後執行 sql/04_add_constraints.sql 建 PK/FK，SSMS 才畫得出關聯圖。

用法：
  python src/import_data.py          # 先匯入 staging
  python src/build_cmdb_model.py     # 再建核心模型
  # 最後在 SSMS 執行 sql/04_add_constraints.sql
"""
from __future__ import annotations

from collections import Counter
from pathlib import Path

import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf
from hostmatch import (
    norm_host,
    ips_of,
    alias_type_of,
    guess_site,
    classify_orphan,
)

ROOT = Path(__file__).resolve().parent.parent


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


def ip_cols(df) -> list[str]:
    """清單類表中欄名含 'IP' 的欄位（管理-IP / IDRAC-IP / IP位址 / IP_Address …）。"""
    return [c for c in df.columns if "IP" in str(c) and not str(c).startswith("_")]


def main():
    conf = load_conf()
    stg, core = conf["staging_schema"], conf["core_schema"]
    engine = get_engine()
    ensure_schema(engine, core)

    tables = list_stg_tables(engine, stg)
    print("staging 表：", tables)

    # ---- 分類 staging 表 ----
    rel_tbls, inv_tbls, inc_tbls, cicsv_tbls = [], [], [], []
    for t in tables:
        cols = list(read_tbl(engine, stg, t).columns)
        colset = set(cols)
        if {"Source_CI_ID", "Target_CI_ID"} <= colset:
            rel_tbls.append(t)
        elif "securityincident" in t.lower():
            # 資安事件表以檔名為準：SOC 匯出的「排程工作」表欄位與事件表完全相同，
            # 無法用欄位區分，故僅認 *_SecurityIncidents。
            inc_tbls.append(t)
        elif {"Name", "CI_Class", "IP_Address"} <= colset:
            cicsv_tbls.append(t)                     # NotebookLM inventory csv
        elif "主機名稱" in colset:                    # 精確欄名（事件/排程只有「來源/目標主機名稱」）
            inv_tbls.append(t)                       # Excel 資產清單
    print(f"關係表：{rel_tbls}\nExcel清單：{inv_tbls}\n"
          f"inventory csv：{cicsv_tbls}\n資安事件：{inc_tbls}")

    # ---- CI 主表容器 ----
    ci: dict[str, dict] = {}                 # match_key -> ci row
    aliases: set[tuple[str, str, str]] = set()   # (match_key, alias 值, alias_type)
    ip2mk: dict[str, str] = {}               # ip -> match_key（先到先得）
    seq = {"inv": 0, "disc": 0, "ext": 0}

    def add_alias(mk: str, raw) -> None:
        raw = str(raw).strip()
        if not raw or raw.lower() == "nan":
            return
        atype = alias_type_of(raw)
        value = raw.lower() if atype in ("fqdn", "ad", "ip") else norm_host(raw)
        if value:
            aliases.add((mk, value, atype))

    def add_ip(mk: str, ip: str) -> None:
        if ip:
            ip2mk.setdefault(ip, mk)
            aliases.add((mk, ip, "ip"))

    def upsert(mk: str, name, business_key: str, source: str, ci_type=None) -> None:
        if not mk:
            return
        if mk not in ci:
            ci[mk] = {
                "business_key": business_key,
                "ci_name": str(name).strip(),
                "match_key": mk,
                "ci_type": ci_type,
                "site": None,
                "source_ref": source,
            }
        aliases.add((mk, mk, "hostname"))
        add_alias(mk, name)

    # 1) 關係表 → 種 CI（穩定 CI_ID 當商業鍵）
    rel_rows = []
    for t in rel_tbls:
        df = read_tbl(engine, stg, t)
        for _, r in df.iterrows():
            upsert(norm_host(r["Source_CI_Name"]), r["Source_CI_Name"],
                   r["Source_CI_ID"], f"{stg}.{t}")
            upsert(norm_host(r["Target_CI_Name"]), r["Target_CI_Name"],
                   r["Target_CI_ID"], f"{stg}.{t}")
            rel_rows.append(r)
    print(f"關係表種下 CI：{len(ci)}")

    # 2a) Excel 清單主機（+ IP 別名）
    for t in inv_tbls:
        df = read_tbl(engine, stg, t)
        hc = find_col(df, "主機名稱")
        if not hc:
            continue
        ipc = ip_cols(df)
        for _, r in df.iterrows():
            mk = norm_host(r[hc])
            if not mk:
                continue
            if mk not in ci:
                seq["inv"] += 1
                upsert(mk, r[hc], f"CI-INV-{seq['inv']:04d}", f"{stg}.{t}")
            else:
                add_alias(mk, r[hc])
            for col in ipc:
                for ip in ips_of(r[col]):
                    add_ip(mk, ip)
    print(f"併入 Excel 清單後 CI：{len(ci)}")

    # 2b) NotebookLM inventory csv（Name + IP_Address + CI_Class）
    for t in cicsv_tbls:
        df = read_tbl(engine, stg, t)
        for _, r in df.iterrows():
            mk = norm_host(r.get("Name", ""))
            if not mk:
                continue
            bk = str(r.get("CI_ID", "")).strip() or f"CI-INV-{seq['inv']:04d}"
            if mk not in ci:
                upsert(mk, r.get("Name", ""), bk, f"{stg}.{t}",
                       ci_type=str(r.get("CI_Class", "")).strip() or None)
            else:
                add_alias(mk, r.get("Name", ""))
            for ip in ips_of(r.get("IP_Address", "")):
                add_ip(mk, ip)
    print(f"併入 inventory csv 後 CI：{len(ci)}")

    # ---- 事件解析：三實體各自對回 CI ----
    orphan_meta: dict[str, dict] = {}

    def note_orphan(key, raw, ips, role, ci_type, src_file, ticket):
        m = orphan_meta.setdefault(key, {
            "raw": str(raw).strip() or key, "ips": set(),
            "roles": Counter(), "n": 0, "files": set(),
            "ticket": "", "ci_type": ci_type,
        })
        for ip in ips:
            m["ips"].add(ip)
        m["roles"][role] += 1
        m["n"] += 1
        m["files"].add(src_file)
        if not m["ticket"] and ticket:
            m["ticket"] = str(ticket).strip()

    def resolve(name, ip_str, role, src_file, ticket):
        """回傳 match_key（對到或補建），對不到任何線索則 None。"""
        k = norm_host(name)
        ips = ips_of(ip_str)
        if k and k in ci:                       # 名稱對到
            if str(name).strip() and norm_host(name) != str(name).strip().lower():
                add_alias(k, name)              # 學到新寫法
            return k
        for ip in ips:                          # 同列對應 IP 對到
            if ip in ip2mk:
                mk = ip2mk[ip]
                add_alias(mk, name)
                return mk
        if not k and not ips:
            return None
        # 補建孤兒
        key = k or ips[0]
        ci_type = classify_orphan(ips, role)
        if key not in ci:
            if ci_type == "EXTERNAL":
                seq["ext"] += 1
                pre, n = "CI-EXT", seq["ext"]
            else:
                seq["disc"] += 1
                pre, n = "CI-DISC", seq["disc"]
            ci[key] = {
                "business_key": f"{pre}-{n:04d}",
                "ci_name": str(name).strip() or key,
                "match_key": key,
                "ci_type": ci_type,
                "site": guess_site(sorted(ips), name),
                "source_ref": src_file,
            }
            aliases.add((key, key, alias_type_of(key)))
        add_alias(key, name)
        for ip in ips:
            add_ip(key, ip)
        note_orphan(key, name, ips, role, ci[key]["ci_type"], src_file, ticket)
        return key

    inc_rows = []
    for t in inc_tbls:
        df = read_tbl(engine, stg, t)
        src = f"{stg}.{t}"
        c_src_n, c_src_ip = find_col(df, "來源主機名稱"), find_col(df, "來源主機IP")
        c_tgt_n, c_tgt_ip = find_col(df, "目標主機名稱"), find_col(df, "目標主機IP")
        c_dev_n, c_dev_ip = find_col(df, "設備主機名稱"), find_col(df, "設備主機IP")
        c_host = find_col(df, "HostName")
        c_ticket = find_col(df, "單號")
        c_risk = find_col(df, "風險等級")
        c_cat = find_col(df, "通報類別")
        c_name = find_col(df, "通報名稱")
        c_time = find_col(df, "Arcsight發生時間", "發佈日期")

        for _, r in df.iterrows():
            ticket = r.get(c_ticket, "")
            src_ip = r.get(c_src_ip, "")
            tgt_ip = r.get(c_tgt_ip, "")
            dev_ip = r.get(c_dev_ip, "")
            tgt_name = r.get(c_tgt_n, "") or r.get(c_host, "")
            src_mk = resolve(r.get(c_src_n, ""), src_ip, "來源", src, ticket)
            tgt_mk = resolve(tgt_name, tgt_ip, "目標", src, ticket)
            dev_mk = resolve(r.get(c_dev_n, ""), dev_ip, "設備", src, ticket)
            inc_rows.append({
                "ticket_no": ticket,
                "source_mk": src_mk, "target_mk": tgt_mk, "device_mk": dev_mk,
                "risk_level": r.get(c_risk, ""),
                "category": r.get(c_cat, ""),
                "title": r.get(c_name, ""),
                "event_time": r.get(c_time, ""),
                "source_ip": ips_of(src_ip)[0] if ips_of(src_ip) else "",
                "target_ip": ips_of(tgt_ip)[0] if ips_of(tgt_ip) else "",
                "device_ip": ips_of(dev_ip)[0] if ips_of(dev_ip) else "",
                "source_ref": src,
            })
    n_disc = sum(1 for v in ci.values() if v["ci_type"] == "DISCOVERED")
    n_ext = sum(1 for v in ci.values() if v["ci_type"] == "EXTERNAL")
    print(f"補建孤兒後 CI：{len(ci)}（DISCOVERED={n_disc}, EXTERNAL={n_ext}）；"
          f"資安事件：{len(inc_rows)} 筆")

    # ---- 指派代理鍵 ci_id，並把 match_key 翻成 ci_id ----
    ci_df = pd.DataFrame(list(ci.values()))
    ci_df.insert(0, "ci_id", range(1, len(ci_df) + 1))
    mk2id = dict(zip(ci_df["match_key"], ci_df["ci_id"]))

    alias_df = pd.DataFrame(
        [{"ci_id": mk2id[mk], "alias": val, "alias_type": at}
         for (mk, val, at) in aliases if mk in mk2id]
    ).drop_duplicates()

    rel_out = pd.DataFrame({
        "parent_ci_id": [mk2id.get(norm_host(r["Source_CI_Name"])) for r in rel_rows],
        "child_ci_id":  [mk2id.get(norm_host(r["Target_CI_Name"])) for r in rel_rows],
        "rel_type":  [r.get("Relationship_Type", "") for r in rel_rows],
        "port_info": [r.get("Port_Info", "") for r in rel_rows],
        "note":      [r.get("Description", "") for r in rel_rows],
    }).dropna(subset=["parent_ci_id", "child_ci_id"])

    inc_df = pd.DataFrame(inc_rows)
    inc_df["source_ci_id"] = inc_df["source_mk"].map(mk2id)
    inc_df["target_ci_id"] = inc_df["target_mk"].map(mk2id)
    inc_df["device_ci_id"] = inc_df["device_mk"].map(mk2id)
    inc_df = inc_df.drop(columns=["source_mk", "target_mk", "device_mk"])

    # 待盤點/外部主機清單
    unmatched_rows = []
    for key, m in orphan_meta.items():
        unmatched_rows.append({
            "ci_id": mk2id.get(key),
            "business_key": ci[key]["business_key"],
            "host_raw": m["raw"],
            "match_key": key,
            "ci_type": m["ci_type"],
            "site": ci[key]["site"],
            "ips": ",".join(sorted(m["ips"])),
            "roles": ",".join(f"{k}:{v}" for k, v in m["roles"].items()),
            "event_count": m["n"],
            "source_files": ",".join(sorted(m["files"])),
            "sample_ticket": m["ticket"],
        })
    unmatched_df = pd.DataFrame(unmatched_rows).sort_values(
        ["ci_type", "event_count"], ascending=[True, False]
    ) if unmatched_rows else pd.DataFrame(
        columns=["ci_id", "business_key", "host_raw", "match_key", "ci_type",
                 "site", "ips", "roles", "event_count", "source_files", "sample_ticket"]
    )

    # id 欄位轉可空整數（Int64），避免 NaN 使欄位變 float 而無法建 FK
    for col in ("parent_ci_id", "child_ci_id"):
        rel_out[col] = rel_out[col].astype("Int64")
    for col in ("source_ci_id", "target_ci_id", "device_ci_id"):
        inc_df[col] = inc_df[col].astype("Int64")
    alias_df["ci_id"] = alias_df["ci_id"].astype("Int64")

    # ---- 寫回資料庫 ----
    ci_df.to_sql("ci", engine, schema=core, if_exists="replace", index=False)
    alias_df.to_sql("ci_alias", engine, schema=core, if_exists="replace", index=False)
    rel_out.to_sql("ci_relationship", engine, schema=core, if_exists="replace", index=False)
    inc_df.to_sql("security_incident", engine, schema=core, if_exists="replace", index=False)
    unmatched_df.to_sql("unmatched_host", engine, schema=core, if_exists="replace", index=False)

    # ---- 另存待盤點清單 CSV（僅 DISCOVERED；EXTERNAL 為外部攻擊者不列） ----
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    todo = unmatched_df[unmatched_df["ci_type"] == "DISCOVERED"]
    todo.to_csv(docs / "待盤點清單.csv", index=False, encoding="utf-8-sig")

    print(f"\n完成！cmdb.ci={len(ci_df)}, ci_alias={len(alias_df)}, "
          f"ci_relationship={len(rel_out)}, security_incident={len(inc_df)}, "
          f"unmatched_host={len(unmatched_df)}（待盤點 DISCOVERED={len(todo)}）")
    print(f"待盤點清單已輸出：{docs / '待盤點清單.csv'}")
    print("下一步：在 SSMS 執行 sql/04_add_constraints.sql 建立 PK/FK，再拉資料庫圖表。")
    engine.dispose()


if __name__ == "__main__":
    main()
