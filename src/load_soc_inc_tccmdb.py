"""把 SOC 資安 INC（E:\\資安INC整理）載入 TCCMDB（輕、host-match 骨幹）。

對應（延續 build_cmdb_model 的 host-match 慣例）：
  日誌列 → cmdb.soc_inc_log，來源/目標/設備三實體『各自』以 match_key/IP 對回 cmdb.ci。
  工單   → cmdb.soc_ticket（來源INC 為商業鍵），target_ci 取該工單最常出現且對得到的目標。
  對不到的主機 → cmdb.soc_unmatched（DISCOVERED 我方待盤點 / EXTERNAL 外部攻擊者）。

設計說明：本 loader 以「穩定的 match_key / IP 別名」對回 CI，不寫死也不覆蓋 build_cmdb_model
產生的 cmdb.ci / cmdb.security_incident，避免那張每次重建、ci_id 會位移的表被污染。

用法：
  python src/load_soc_inc_tccmdb.py                 # dry-run：只解析與統計，不寫入
  python src/load_soc_inc_tccmdb.py --apply         # 實際寫入 TCCMDB
  python src/load_soc_inc_tccmdb.py --apply --dir "E:/資安INC整理" --period 1150818-1150907
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path

import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf
from hostmatch import classify_orphan, guess_site
import soc_inc


def build_indexes(engine, core: str):
    """從 TCCMDB 現有核心表建立 match_key→ci_id、ip→ci_id 索引。"""
    ci = pd.read_sql(f"SELECT ci_id, match_key, ci_name FROM [{core}].[ci]", engine)
    mk2id = {str(k): int(v) for k, v in zip(ci["match_key"], ci["ci_id"]) if str(k).strip()}
    ip2id: dict[str, int] = {}
    try:
        al = pd.read_sql(
            f"SELECT ci_id, alias FROM [{core}].[ci_alias] WHERE alias_type='ip'", engine)
        ip2id = {str(a): int(i) for i, a in zip(al["ci_id"], al["alias"]) if str(a).strip()}
    except Exception:
        pass
    return mk2id, ip2id


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    ap.add_argument("--dir", default=str(soc_inc.DEFAULT_DIR))
    ap.add_argument("--period", default=None, help="只跑單一週期（如 1150818-1150907）")
    args = ap.parse_args()

    root = Path(args.dir)
    conf = load_conf()
    core = conf["core_schema"]
    engine = get_engine()                     # 預設連 tccmdb

    print(f"[1/4] 解析 {root} …")
    logs = soc_inc.load_logs(root)
    if args.period:
        logs = logs[logs["period"] == args.period].reset_index(drop=True)
    if logs.empty:
        print("沒有資料，結束。")
        return
    docx = soc_inc.build_docx_map(root)

    print(f"[2/4] 以 cmdb.ci 對回 CI …")
    mk2id, ip2id = build_indexes(engine, core)
    print(f"  索引：match_key={len(mk2id)}、ip={len(ip2id)}")

    # 三實體各自解析
    unmatched: dict[str, dict] = {}

    def note(name, ip, role, inc):
        ips = [ip] if ip else []
        ci_type = classify_orphan(ips, role)
        m = unmatched.setdefault(name or ip, {
            "host_raw": name or ip, "ips": set(), "ci_type": ci_type,
            "roles": Counter(), "event_count": 0, "sample_inc": inc,
            "site": guess_site(ips, name),
        })
        if ip:
            m["ips"].add(ip)
        m["roles"][role] += 1
        m["event_count"] += 1

    def resolve(name, ip, role, inc):
        cid, _mk = soc_inc.resolve_ci(name, ip, mk2id, ip2id)
        if cid is None and (name or ip):
            note(name, ip, role, inc)
        return cid

    src_ci, tgt_ci, dev_ci = [], [], []
    for r in logs.itertuples(index=False):
        src_ci.append(resolve(r.src_name, r.src_ip, "來源", r.inc_no))
        tgt_ci.append(resolve(r.tgt_name, r.tgt_ip, "目標", r.inc_no))
        dev_ci.append(resolve(r.dev_name, r.dev_ip, "設備", r.inc_no))
    logs = logs.assign(source_ci_id=src_ci, target_ci_id=tgt_ci, device_ci_id=dev_ci)
    for c in ("source_ci_id", "target_ci_id", "device_ci_id"):
        logs[c] = logs[c].astype("Int64")

    matched_tgt = logs["target_ci_id"].notna().sum()
    print(f"  日誌 {len(logs)} 列；目標對回 CI {matched_tgt} 列；"
          f"未匹配主機 {len(unmatched)} 個")

    print(f"[3/4] 彙整工單層 …")
    tickets = soc_inc.build_tickets(logs, docx)
    # 每工單主要目標 CI：最常出現且對得到的 target_ci_id
    prim = {}
    for inc, g in logs.groupby("inc_no"):
        vc = g["target_ci_id"].dropna()
        prim[inc] = int(vc.value_counts().index[0]) if len(vc) else None
    tickets["target_ci_id"] = tickets["inc_no"].map(prim).astype("Int64")

    um_rows = [{
        "host_raw": m["host_raw"], "ci_type": m["ci_type"], "site": m["site"],
        "ips": ",".join(sorted(m["ips"])),
        "roles": ",".join(f"{k}:{v}" for k, v in m["roles"].items()),
        "event_count": m["event_count"], "sample_inc": m["sample_inc"],
    } for m in unmatched.values()]
    um_df = (pd.DataFrame(um_rows).sort_values(["ci_type", "event_count"],
             ascending=[True, False]) if um_rows else pd.DataFrame(
             columns=["host_raw", "ci_type", "site", "ips", "roles",
                      "event_count", "sample_inc"]))

    n_disc = (um_df["ci_type"] == "DISCOVERED").sum() if len(um_df) else 0
    n_ext = (um_df["ci_type"] == "EXTERNAL").sum() if len(um_df) else 0
    print(f"  工單 {len(tickets)} 張；未匹配 DISCOVERED={n_disc}（待盤點）、EXTERNAL={n_ext}（外部）")

    if not args.apply:
        print("\n[dry-run] 未寫入。加 --apply 實際寫入。以下為工單樣本：")
        print(tickets.head(8)[["inc_no", "title", "event_count",
                               "target_hosts", "target_ci_id"]].to_string(index=False))
        engine.dispose()
        return

    print(f"[4/4] 寫入 TCCMDB（{core}）…")
    ensure_schema(engine, core)
    tickets.to_sql("soc_ticket", engine, schema=core, if_exists="replace", index=False)
    logs.to_sql("soc_inc_log", engine, schema=core, if_exists="replace",
                index=False, chunksize=2000)
    um_df.to_sql("soc_unmatched", engine, schema=core, if_exists="replace", index=False)

    # PK / 索引（供 SSMS 畫圖與查詢）；pandas to_sql 會把字串建成 NVARCHAR(MAX)，
    # 不能當索引鍵，故先收斂鍵欄位型別。
    with engine.begin() as c:
        c.execute(text(f"ALTER TABLE [{core}].[soc_ticket] ALTER COLUMN inc_no varchar(40) NOT NULL"))
        c.execute(text(f"""
            IF NOT EXISTS(SELECT 1 FROM sys.key_constraints WHERE name='PK_soc_ticket')
              ALTER TABLE [{core}].[soc_ticket] ADD CONSTRAINT PK_soc_ticket PRIMARY KEY(inc_no)"""))
        c.execute(text(f"ALTER TABLE [{core}].[soc_inc_log] ALTER COLUMN inc_no varchar(40) NOT NULL"))
        c.execute(text(f"""
            IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_soc_log_inc')
              CREATE INDEX IX_soc_log_inc ON [{core}].[soc_inc_log](inc_no);"""))
        c.execute(text(f"""
            IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_soc_log_tgt')
              CREATE INDEX IX_soc_log_tgt ON [{core}].[soc_inc_log](target_ci_id);"""))

    # 待盤點清單（DISCOVERED）另存 CSV，與 build_cmdb_model 一致
    docs = Path(__file__).resolve().parent.parent / "docs"
    docs.mkdir(exist_ok=True)
    if len(um_df):
        um_df[um_df["ci_type"] == "DISCOVERED"].to_csv(
            docs / "待盤點清單_SOC.csv", index=False, encoding="utf-8-sig")

    print(f"完成！cmdb.soc_ticket={len(tickets)}, soc_inc_log={len(logs)}, "
          f"soc_unmatched={len(um_df)}")
    print("待盤點（DISCOVERED）已另存 docs/待盤點清單_SOC.csv")
    engine.dispose()


if __name__ == "__main__":
    main()
