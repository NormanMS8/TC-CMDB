"""把 SOC 歷史人工答覆入庫（A：DB 鏡像／可查詢），兩庫並進。

來源：`E:\\資安INC整理\\SOC通報彙整表` 下各期已填 xlsx（與 fill v1.3 同一組歷史檔）。
解析共用 soc_answers.py。每個 INC 取「最終答覆」（人工 > 機器 > 待填；同級取較新檔）。

產出：
  cmdb.soc_answer（tccmdb）/ ITSM.SecurityAnswer（ChatCMDB）
      inc_no, answer, kind, is_pentest, src_ip, tgt_ip, summary, src_file
  cmdb.soc_ticket 補 fix_result 欄並依 inc_no 回填（P3）
  docs/soc_answers_kb.csv（檢視用）

用法：
  python src/load_soc_answers.py                 # dry-run：解析統計、寫 CSV，不動 DB
  python src/load_soc_answers.py --apply         # 寫入兩庫並回填 soc_ticket.fix_result
  python src/load_soc_answers.py --apply --dir "E:/資安INC整理/SOC通報彙整表" --recursive
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd
from sqlalchemy import text

from db import get_engine, ensure_schema, load_conf
import soc_answers

DEFAULT_DIR = Path(r"E:\資安INC整理\SOC通報彙整表")
CHAT_DB = "ChatCMDB"
_KIND_RANK = {"human": 3, "machine": 2, "pending": 1}


def pick_final(records: list[dict]) -> dict[str, dict]:
    """每個 INC 取最終答覆：人工 > 機器 > 待填；同級取較新檔（mtime）。"""
    best: dict[str, dict] = {}
    for r in records:
        inc = r["inc"]
        cur = best.get(inc)
        if cur is None or (_KIND_RANK.get(r["kind"], 0), r.get("_mtime", 0)) > \
                (_KIND_RANK.get(cur["kind"], 0), cur.get("_mtime", 0)):
            best[inc] = r
    return best


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    ap.add_argument("--dir", default=str(DEFAULT_DIR), help="歷史答覆資料夾")
    ap.add_argument("--recursive", action="store_true",
                    help="遞迴子目錄尋找已填 xlsx")
    args = ap.parse_args()

    root = Path(args.dir)
    print(f"[1/4] 解析歷史答覆：{root}（recursive={args.recursive}）")
    files = soc_answers.find_answer_files([root], recursive=args.recursive)
    print(f"  找到 {len(files)} 個已填 xlsx")
    records: list[dict] = []
    for f in files:
        mtime = f.stat().st_mtime
        for r in soc_answers.parse_file(f):
            r["_mtime"] = mtime
            records.append(r)
    print(f"  解析答覆列 {len(records)} 筆")

    final = pick_final(records)
    rows = [{
        "inc_no": inc,
        "answer": r["answer"],
        "kind": r["kind"],
        "is_pentest": int(soc_answers.is_pentest_answer(r["answer"])),
        "src_ip": r["src_ip"], "tgt_ip": r["tgt_ip"],
        "summary": r["summary"], "src_file": r["src_file"],
    } for inc, r in sorted(final.items())]
    df = pd.DataFrame(rows, columns=["inc_no", "answer", "kind", "is_pentest",
                                     "src_ip", "tgt_ip", "summary", "src_file"])
    kc = df["kind"].value_counts().to_dict()
    print(f"  不同 INC {len(df)}；分類 {kc}；滲透類 {int(df['is_pentest'].sum())}")

    # CSV（檢視用）
    docs = Path(__file__).resolve().parent.parent / "docs"
    docs.mkdir(exist_ok=True)
    csv_path = docs / "soc_answers_kb.csv"
    df.to_csv(csv_path, index=False, encoding="utf-8-sig")
    print(f"  已寫 {csv_path}")

    if not df.empty:
        print("  人工答覆 TOP：")
        for ans, c in df[df.kind == "human"]["answer"].value_counts().head(8).items():
            print(f"    {c:4d}  {str(ans)[:50]}")

    if not args.apply:
        print("\n[dry-run] 未寫入 DB。加 --apply 寫入兩庫並回填 soc_ticket.fix_result。")
        return

    conf = load_conf()
    core = conf["core_schema"]

    # ── tccmdb ──
    print(f"[2/4] 寫入 tccmdb.{core}.soc_answer …")
    eng = get_engine()
    ensure_schema(eng, core)
    df.to_sql("soc_answer", eng, schema=core, if_exists="replace", index=False)
    with eng.begin() as c:
        c.execute(text(f"ALTER TABLE [{core}].[soc_answer] "
                       f"ALTER COLUMN inc_no varchar(40) NOT NULL"))
        c.execute(text(f"""IF NOT EXISTS(SELECT 1 FROM sys.key_constraints
                   WHERE name='PK_soc_answer')
                   ALTER TABLE [{core}].[soc_answer]
                   ADD CONSTRAINT PK_soc_answer PRIMARY KEY(inc_no)"""))
    # 回填 soc_ticket.fix_result（P3）
    print(f"[3/4] 回填 {core}.soc_ticket.fix_result …")
    with eng.begin() as c:
        c.execute(text(f"""IF COL_LENGTH('{core}.soc_ticket','fix_result') IS NULL
                   ALTER TABLE [{core}].[soc_ticket] ADD fix_result nvarchar(max)"""))
        c.execute(text(f"""IF COL_LENGTH('{core}.soc_ticket','fix_kind') IS NULL
                   ALTER TABLE [{core}].[soc_ticket] ADD fix_kind varchar(16)"""))
        r = c.execute(text(f"""UPDATE t SET t.fix_result=a.answer, t.fix_kind=a.kind
                   FROM [{core}].[soc_ticket] t
                   JOIN [{core}].[soc_answer] a ON a.inc_no=t.inc_no"""))
        print(f"  soc_ticket 回填 {r.rowcount} 列")
    eng.dispose()

    # ── ChatCMDB ──
    print(f"[4/4] 寫入 ChatCMDB.ITSM.SecurityAnswer …")
    try:
        chat = get_engine(database=CHAT_DB)
        ensure_schema(chat, "ITSM")
        df.to_sql("SecurityAnswer", chat, schema="ITSM",
                  if_exists="replace", index=False)
        with chat.begin() as c:
            c.execute(text("ALTER TABLE [ITSM].[SecurityAnswer] "
                           "ALTER COLUMN inc_no varchar(40) NOT NULL"))
            c.execute(text("""IF NOT EXISTS(SELECT 1 FROM sys.key_constraints
                       WHERE name='PK_SecurityAnswer')
                       ALTER TABLE [ITSM].[SecurityAnswer]
                       ADD CONSTRAINT PK_SecurityAnswer PRIMARY KEY(inc_no)"""))
        chat.dispose()
        print("  ChatCMDB 完成")
    except Exception as e:
        print(f"  [警告] ChatCMDB 寫入失敗（略過）：{str(e)[:160]}")

    print(f"\n完成！soc_answer={len(df)} 列（CSV：{csv_path}）")


if __name__ == "__main__":
    main()
