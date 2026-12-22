"""比對 Google 表『TISAC_交管組』情資，初判「情資處理方式」是否須處理。

取代舊做法（Apps Script 對情資簡述全文做關鍵字取代，易套錯的原因：沒有先拆欄位、
沒有先分型，就直接用同一套關鍵字掃全文，導致跨類型誤判）。本工具改成四段式：

  Stage A 結構化解析：用【情資主旨】/【情資發佈時間】/【發送編號】把情資簡述拆欄，
           之後只拿「情資主旨」這一段去分型/比對，不再整段掃。
  Stage B 類型分類：情資主旨關鍵字 vs docs/intel_rules_草稿.csv（沿用既有規則表，
           規則有先後順序，第一個命中的算數，不是全部規則亂槍打鳥）。
  Stage C 候選主機：由分頁名稱（TISAC_A0105 → 代碼 A0105）查
           cmdb.host_system_category_map.tisac_f202_code，找出這批情資理論上
           跟哪些系統別/主機有關（沿用系統別/TISAC 整合的 cmdb.* 表）。
  Stage D 判定：依 intel_rules 的「可否用現有資料」分流——
           可用現有資料的類型（VULN_DEVICE/NOTICE/REPORT）給比較有把握的建議；
           缺資料的類型（IoC_*／VULN_SOFTWARE）一律「須處理／待補資料」，
           並記錄具體缺什麼，不是憑感覺猜。

**只讀、只輸出本地報表**，不會寫回 Google 表（本環境沒有 Sheets 寫入權限/憑證，
且這是共用文件，寫回應該另外經你確認後再做，不在本工具範圍）。

用法：
  python src/tisac_intel.py                          # 預設掃 TISAC_A0101~A0108
  python src/tisac_intel.py --sheets TISAC_A0105,TISAC_A0107
  python src/tisac_intel.py --out docs/情資處理方式_比對結果.csv
"""
from __future__ import annotations

import argparse
import io
import re
from pathlib import Path
from urllib.parse import quote

import pandas as pd
import requests
from sqlalchemy import text

from db import get_engine, load_conf
from sheets_auth import SHEET_ID

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SHEETS = [f"TISAC_A01{n:02d}" for n in range(1, 9)]   # A0101~A0108
RULES_CSV = ROOT / "docs" / "intel_rules_草稿.csv"

_BRACKET_RE = re.compile(r"【([^】]+)】[：:]\s*(.*?)(?=(?:【[^】]+】[：:])|$)", re.S)


def fetch_worksheet(sheet_name: str) -> pd.DataFrame | None:
    """透過公開 gviz CSV 匯出讀一個分頁（免帳密，前提：該表仍為「知道連結可查看」）。"""
    url = (f"https://docs.google.com/spreadsheets/d/{SHEET_ID}/gviz/tq"
           f"?tqx=out:csv&sheet={quote(sheet_name)}")
    r = requests.get(url, timeout=30)
    if r.status_code != 200:
        return None
    df = pd.read_csv(io.StringIO(r.text), dtype=str)
    if df.shape[1] < 5:
        return None
    # 固定拿前 8 欄，用位置對（各分頁表頭文字略有出入，例如 C 欄名稱不完全一樣）
    cols = ["item_no", "received_date", "intel_source", "brief_raw",
            "current_status", "handler", "completed_date", "note"]
    df = df.iloc[:, :len(cols)]
    df.columns = cols[:df.shape[1]]
    df = df.dropna(subset=["brief_raw"]).reset_index(drop=True)
    return df


def parse_brief(raw: str) -> dict:
    """把情資簡述拆成 {情資主旨, 情資發佈時間, 發送編號, ...其他標籤}。"""
    fields = {}
    if not isinstance(raw, str):
        return fields
    for label, val in _BRACKET_RE.findall(raw):
        fields[label.strip()] = val.strip().rstrip("。").strip()
    return fields


def load_intel_rules() -> pd.DataFrame:
    return pd.read_csv(RULES_CSV, dtype=str)


def classify_type(subject: str, rules: pd.DataFrame) -> dict:
    """情資主旨關鍵字比對（依 rules 表列順序，第一個命中為準）。"""
    s = subject or ""
    for r in rules.itertuples(index=False):
        if r.主旨關鍵字 in s:
            return {
                "matched_keyword": r.主旨關鍵字, "intel_type": r.情資類型,
                "reply_template": r.回覆樣板, "need_data": r.需要資料,
                "data_ready": r.可否用現有資料,
            }
    return {"matched_keyword": None, "intel_type": "UNCLASSIFIED",
            "reply_template": None, "need_data": None, "data_ready": "未分類"}


def load_candidates(engine, tisac_code: str) -> pd.DataFrame:
    """依 TISAC 代碼查候選系統別/主機（含 OS，來源 cmdb.pc_asset）。"""
    q = text("""
        SELECT DISTINCT h.matched_ci_id, h.host_raw, m.system_category, p.os, p.os_version
        FROM cmdb.host_system_category_map m
        JOIN cmdb.host_system_category h ON h.row_num = m.row_num
        LEFT JOIN cmdb.pc_asset p ON p.matched_ci_id = h.matched_ci_id
        WHERE m.tisac_f202_code = :code AND h.record_status = 'ACTIVE'
    """)
    with engine.connect() as cn:
        return pd.read_sql(q, cn, params={"code": tisac_code})


def decide_status(intel_type: str, data_ready: str, n_candidates: int) -> tuple[str, str]:
    """回傳 (建議狀態, 判斷依據)。原則：資料不夠時寧可標須處理，不猜答案。"""
    if intel_type == "UNCLASSIFIED":
        return "須人工分型", "主旨未命中 intel_rules_草稿.csv 任何關鍵字，規則表可能要補"
    if intel_type == "NOTICE":
        return "免處理(知悉)", "分類為『知悉類』通知，與本單位資產判定無關"
    if intel_type == "REPORT":
        return "須處理", "分類為『回報類』，需彙整 soc_inc_log/防火牆統計後填數字（本工具未自動彙整，待人工/後續版本）"
    if data_ready and data_ready.startswith("可"):
        # VULN_DEVICE 等：資料理論上夠，但本版本未做設備/廠牌關鍵字比對，先仍提示須複核
        if n_candidates == 0:
            return "免處理(查無我方主機屬此分頁系統別)", "TISAC 代碼在 cmdb.host_system_category_map 查無候選主機，建議人工確認後再降級"
        return "須處理", f"分類為 {intel_type}，現有資料可查證，但本工具僅初篩候選主機（{n_candidates} 台），尚未比對設備/廠牌明細，待人工確認"
    # 缺資料類型（IoC_*／VULN_SOFTWARE）：一律須處理，記錄缺什麼
    reason = f"分類為 {intel_type}，缺必要資料（{data_ready or '未知'}）：需求資料＝{intel_type}"
    if n_candidates:
        reason += f"；本分頁已知候選主機 {n_candidates} 台，供人工複核參考"
    else:
        reason += "；本分頁查無候選主機，仍建議人工確認（可能是清單未收/對回率不足）"
    return "須處理", reason


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sheets", default=None, help="逗號分隔的分頁名稱，預設 TISAC_A0101~A0108")
    ap.add_argument("--out", default=None, help="輸出檔（預設 docs/情資處理方式_比對結果_<今天>.csv）")
    args = ap.parse_args()
    sheet_names = args.sheets.split(",") if args.sheets else DEFAULT_SHEETS

    rules = load_intel_rules()
    print(f"[1/3] 載入分型規則：{len(rules)} 條（docs/intel_rules_草稿.csv）")

    conf = load_conf()
    engine = get_engine()
    print(f"[2/3] 連上 TCCMDB（{conf['database']}），逐分頁抓取與比對 …")

    all_rows = []
    cand_cache: dict[str, pd.DataFrame] = {}
    for sheet in sheet_names:
        df = fetch_worksheet(sheet)
        if df is None or df.empty:
            print(f"  {sheet}: 讀不到或空白，略過")
            continue
        m = re.search(r"(A\d{4})", sheet)
        tisac_code = m.group(1) if m else None
        if tisac_code and tisac_code not in cand_cache:
            cand_cache[tisac_code] = load_candidates(engine, tisac_code)
        cand = cand_cache.get(tisac_code, pd.DataFrame())
        n_cand = cand["matched_ci_id"].nunique() if len(cand) else 0

        n_flag = 0
        for r in df.itertuples(index=False):
            fields = parse_brief(r.brief_raw)
            subject = fields.get("情資主旨", r.brief_raw[:100])
            cls = classify_type(subject, rules)
            status, reason = decide_status(cls["intel_type"], cls["data_ready"], n_cand)
            if status not in ("免處理(知悉)",) and not status.startswith("免處理"):
                n_flag += 1
            all_rows.append({
                "worksheet": sheet, "tisac_code": tisac_code,
                "item_no": r.item_no, "received_date": r.received_date,
                "發送編號": fields.get("發送編號"), "情資主旨": subject,
                "情資發佈時間": fields.get("情資發佈時間"),
                "既有_情資處理方式": r.current_status,
                "intel_type": cls["intel_type"], "matched_keyword": cls["matched_keyword"],
                "候選主機數": n_cand,
                "建議_情資處理方式": status, "判斷依據": reason,
            })
        print(f"  {sheet}: {len(df)} 列，候選主機 {n_cand} 台，建議須處理 {n_flag} 筆")

    out = pd.DataFrame(all_rows)
    out_path = Path(args.out) if args.out else ROOT / "docs" / "情資處理方式_比對結果.csv"
    out.to_csv(out_path, index=False, encoding="utf-8-sig")

    print(f"\n[3/3] 完成！共 {len(out)} 筆，已輸出 {out_path}")
    if len(out):
        print(out["建議_情資處理方式"].value_counts().to_string())
    engine.dispose()


if __name__ == "__main__":
    main()
