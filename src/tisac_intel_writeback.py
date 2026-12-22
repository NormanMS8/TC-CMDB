"""把 tisac_intel.py 的分型/比對結果寫回 Google 表『TISAC_交管組』備份副本。

只在既有欄位（到 H 備註）之後**新增 4 欄**：情資類型／候選主機數／建議_情資處理方式／
判斷依據。**不動 A~H 任何既有欄位**，尤其不動 E 欄「情資處理方式」——那是人工欄位，
本工具只提供旁欄建議供人工複核，不直接覆蓋。

每個分頁的標題列位置不固定（前面可能有合併的文件編號/機密等級列），因此不寫死列號，
改成動態找出「項次」那一列當表頭列，資料列從表頭下一列開始，直到情資簡述欄空白為止。

用法：
  python src/tisac_intel_writeback.py                 # dry-run：只印出前幾筆將寫入的內容
  python src/tisac_intel_writeback.py --apply          # 實際寫入
  python src/tisac_intel_writeback.py --apply --sheets TISAC_A0105
"""
from __future__ import annotations

import argparse

from db import get_engine
from sheets_auth import SHEET_ID, get_sheets_service
from tisac_intel import (DEFAULT_SHEETS, classify_type, decide_status,
                          load_candidates, load_intel_rules, parse_brief)

NEW_COLS = ["情資類型", "候選主機數", "建議_情資處理方式", "判斷依據"]
START_COL = "I"   # 既有欄位到 H 為止，新欄從 I 開始
END_COL = "L"


def find_header_and_data(values: list[list[str]]) -> tuple[int, list[list[str]]]:
    """回傳 (表頭列在 values 中的 0-based index, 資料列 list)。"""
    header_idx = None
    for i, row in enumerate(values):
        if row and row[0].strip() == "項次":
            header_idx = i
            break
    if header_idx is None:
        raise ValueError("找不到「項次」表頭列")
    data = []
    for row in values[header_idx + 1:]:
        brief = row[3] if len(row) > 3 else ""
        if not str(brief).strip():
            break
        data.append(row)
    return header_idx, data


def process_sheet(svc, engine, rules, sheet_name: str):
    resp = svc.spreadsheets().values().get(
        spreadsheetId=SHEET_ID, range=f"{sheet_name}!A1:H1000").execute()
    values = resp.get("values", [])
    if not values:
        return None
    header_idx, data = find_header_and_data(values)

    import re
    m = re.search(r"(A\d{4})", sheet_name)
    tisac_code = m.group(1) if m else None
    cand = load_candidates(engine, tisac_code) if tisac_code else None
    n_cand = cand["matched_ci_id"].nunique() if cand is not None and len(cand) else 0

    out_rows = []
    for row in data:
        brief = row[3] if len(row) > 3 else ""
        fields = parse_brief(brief)
        subject = fields.get("情資主旨", str(brief)[:100])
        cls = classify_type(subject, rules)
        status, reason = decide_status(cls["intel_type"], cls["data_ready"], n_cand)
        out_rows.append([cls["intel_type"], n_cand, status, reason])

    sheet_header_row = header_idx + 1          # 0-based -> 1-based 列號
    data_start_row = sheet_header_row + 1
    return {
        "sheet_name": sheet_name, "tisac_code": tisac_code, "n_cand": n_cand,
        "header_row": sheet_header_row, "data_start_row": data_start_row,
        "n_rows": len(out_rows), "out_rows": out_rows,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    ap.add_argument("--sheets", default=None, help="逗號分隔分頁名稱，預設 TISAC_A0101~A0108")
    args = ap.parse_args()
    sheet_names = args.sheets.split(",") if args.sheets else DEFAULT_SHEETS

    svc = get_sheets_service()
    rules = load_intel_rules()
    engine = get_engine()

    plans = []
    for sheet_name in sheet_names:
        print(f"處理 {sheet_name} …")
        plan = process_sheet(svc, engine, rules, sheet_name)
        if plan is None:
            print("  讀不到資料，略過")
            continue
        plans.append(plan)
        print(f"  表頭在第 {plan['header_row']} 列，資料 {plan['n_rows']} 列（第 "
              f"{plan['data_start_row']}~{plan['data_start_row']+plan['n_rows']-1} 列）、"
              f"候選主機 {plan['n_cand']} 台")

    if not args.apply:
        print("\n[dry-run] 未寫入。加 --apply 實際寫入。以下為第一個分頁前 3 筆樣本：")
        if plans:
            p = plans[0]
            print(f"  分頁：{p['sheet_name']}　新欄位範圍：{START_COL}{p['header_row']}:{END_COL}{p['data_start_row']+p['n_rows']-1}")
            print(" ", NEW_COLS)
            for r in p["out_rows"][:3]:
                print(" ", r)
        engine.dispose()
        return

    print(f"\n寫入 {len(plans)} 個分頁 …")
    body = {"valueInputOption": "RAW", "data": []}
    for p in plans:
        rng = f"{p['sheet_name']}!{START_COL}{p['header_row']}:{END_COL}{p['data_start_row']+p['n_rows']-1}"
        body["data"].append({"range": rng, "values": [NEW_COLS] + p["out_rows"]})
    resp = svc.spreadsheets().values().batchUpdate(
        spreadsheetId=SHEET_ID, body=body).execute()
    print(f"完成！共更新 {resp.get('totalUpdatedCells', '?')} 個儲存格、"
          f"{resp.get('totalUpdatedSheets', '?')} 個分頁。")
    engine.dispose()


if __name__ == "__main__":
    main()
