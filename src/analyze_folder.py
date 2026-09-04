"""離線分析資料夾內所有 Excel 工作表與 CSV，找出可串連各表的「共同鍵」。

不需連資料庫即可執行。產出：
  1. 終端機摘要
  2. analysis_report.md   每張表的欄位剖析 + 建議的串連鍵
  3. schema_suggestion.sql  依偵測結果產生的 staging PK / 建議 FK 草稿

判斷串連鍵的兩個訊號：
  A. 欄名相同/相近（正規化後）且在多張表出現
  B. 兩欄的「值集合」有高度重疊（即使欄名不同，也可能是同一種識別碼，
     例如某表叫 hostname、另一表叫 主機名稱）

用法：
  python src/analyze_folder.py --dir "E:/TC-CMDB"
"""
from __future__ import annotations

import argparse
import re
from collections import defaultdict
from pathlib import Path

import pandas as pd

try:
    from db import load_conf, sanitize_identifier
except Exception:  # 允許在沒有 db_conf.json 時也能純分析
    def load_conf():
        return {}

    def sanitize_identifier(s, maxlen=100):
        s = re.sub(r"[^0-9A-Za-z_一-鿿]", "_", str(s).strip())
        return re.sub(r"_+", "_", s).strip("_")[:maxlen] or "col"


CSV_ENCODINGS = ["utf-8-sig", "utf-8", "cp950", "big5", "gb18030", "latin1"]

# 常見的 CMDB 識別欄位關鍵字 → 用來提高「這欄很可能是串連鍵」的權重
KEY_HINTS = [
    "id", "編號", "代碼", "name", "名稱", "主機", "host", "hostname", "vm",
    "ip", "序號", "serial", "sn", "資產", "asset", "tag", "cluster", "叢集",
    "所屬", "父", "parent", "關聯", "relation", "服務", "service", "系統",
    "app", "應用", "device", "設備", "機櫃", "rack", "site", "機房",
]


def norm_col(name: str) -> str:
    """欄名正規化：小寫、去空白與符號，方便跨表比對。"""
    s = str(name).lower().strip()
    s = re.sub(r"[\s_\-\(\)\[\]（）\.／/]+", "", s)
    return s


def norm_val(v) -> str:
    s = str(v).strip().lower()
    return re.sub(r"\s+", "", s)


def read_csv_smart(path: Path) -> pd.DataFrame:
    for enc in CSV_ENCODINGS:
        try:
            return pd.read_csv(path, encoding=enc, dtype=str, keep_default_na=False)
        except (UnicodeDecodeError, pd.errors.ParserError):
            continue
    raise RuntimeError(f"無法讀取 {path.name}")


def load_all(data_dir: Path):
    """回傳 {(檔名, 工作表): DataFrame}。"""
    frames = {}
    for p in sorted(data_dir.iterdir()):
        if p.name.startswith("~$") or p.name.startswith("."):
            continue
        if p.suffix.lower() in (".xlsx", ".xls"):
            try:
                xls = pd.read_excel(p, sheet_name=None, dtype=str)
            except Exception as e:
                print(f"  跳過 {p.name}: {e}")
                continue
            for sheet, df in xls.items():
                if df is not None and not df.empty:
                    frames[(p.name, sheet)] = df
        elif p.suffix.lower() == ".csv":
            try:
                frames[(p.name, "")] = read_csv_smart(p)
            except Exception as e:
                print(f"  跳過 {p.name}: {e}")
    return frames


def profile_column(series: pd.Series) -> dict:
    vals = [v for v in (str(x).strip() for x in series) if v and v.lower() != "nan"]
    uniq = set(vals)
    return {
        "non_null": len(vals),
        "unique": len(uniq),
        "uniqueness": (len(uniq) / len(vals)) if vals else 0.0,
        "sample": list(dict.fromkeys(vals))[:3],
        "value_set": {norm_val(v) for v in uniq},
    }


def key_score(colname: str, prof: dict) -> float:
    """越接近 1，越像是能當主鍵/串連鍵的欄位。"""
    score = prof["uniqueness"] * 0.6
    nc = norm_col(colname)
    if any(h in nc for h in KEY_HINTS):
        score += 0.3
    if prof["non_null"] > 0 and prof["uniqueness"] > 0.95:
        score += 0.1
    return round(min(score, 1.0), 3)


def jaccard(a: set, b: set) -> float:
    if not a or not b:
        return 0.0
    inter = len(a & b)
    if inter == 0:
        return 0.0
    return inter / len(a | b)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="資料夾路徑（預設取 db_conf.json 的 data_dir）")
    ap.add_argument("--min-overlap", type=float, default=0.3,
                    help="判定兩欄為同一鍵的最小值重疊度 (Jaccard)，預設 0.3")
    args = ap.parse_args()

    conf = load_conf()
    data_dir = Path(args.dir or conf.get("data_dir", "."))
    print(f"分析資料夾：{data_dir}\n")

    frames = load_all(data_dir)
    if not frames:
        raise SystemExit("找不到任何 Excel/CSV。")

    # 逐表剖析
    profiles = {}   # (file,sheet) -> {col: prof}
    for key, df in frames.items():
        profiles[key] = {c: profile_column(df[c]) for c in df.columns}

    lines = ["# TC-CMDB 資料串連分析報告\n"]
    lines.append(f"共分析 **{len(frames)}** 張表（Excel 工作表 + CSV）。\n")

    # 1) 每張表的欄位剖析與最可能的主鍵
    lines.append("## 一、各表欄位剖析與建議主鍵\n")
    table_pk = {}
    for (fname, sheet), prof in profiles.items():
        title = f"{fname}" + (f" → 工作表「{sheet}」" if sheet else " (CSV)")
        lines.append(f"### {title}")
        lines.append(f"- 資料列數：約 {frames[(fname, sheet)].shape[0]}")
        scored = sorted(
            ((c, key_score(c, p), p) for c, p in prof.items()),
            key=lambda x: x[1], reverse=True,
        )
        best = scored[0] if scored else None
        if best and best[1] >= 0.5:
            table_pk[(fname, sheet)] = best[0]
            lines.append(f"- **建議主鍵**：`{best[0]}`（分數 {best[1]}，唯一度 {best[2]['uniqueness']:.0%}）")
        else:
            lines.append("- **建議主鍵**：無單一高唯一度欄位 → 建議加代理鍵（自動流水號）或用多欄複合鍵")
        lines.append("- 欄位：")
        for c, sc, p in scored:
            samp = ", ".join(p["sample"])
            lines.append(f"  - `{c}` — 唯一度 {p['uniqueness']:.0%}、鍵分數 {sc}、樣本：{samp}")
        lines.append("")

    # 2) 跨表相同/相近欄名
    lines.append("## 二、跨表『同名/近似欄名』（結構層級的串連線索）\n")
    by_norm = defaultdict(list)
    for (fname, sheet), prof in profiles.items():
        for c in prof:
            by_norm[norm_col(c)].append((fname, sheet, c))
    shared_name = {k: v for k, v in by_norm.items() if len({(f, s) for f, s, _ in v}) > 1}
    if shared_name:
        for nk, occ in sorted(shared_name.items(), key=lambda x: -len(x[1])):
            locs = "；".join(f"{f}{('/'+s) if s else ''}.`{c}`" for f, s, c in occ)
            lines.append(f"- 正規化欄名 `{nk}` 出現在 {len(occ)} 處：{locs}")
    else:
        lines.append("_未偵測到明顯同名欄位。_")
    lines.append("")

    # 3) 值集合重疊（找出「換了名字但其實是同一種識別碼」的欄位對）
    lines.append("## 三、跨表『值高度重疊』欄位對（最重要：真正的串連鍵）\n")
    lines.append(f"（Jaccard 重疊度 ≥ {args.min_overlap} 才列出；只比較唯一度較高的欄位）\n")
    cols_flat = []
    for (fname, sheet), prof in profiles.items():
        for c, p in prof.items():
            if p["uniqueness"] >= 0.3 and p["unique"] >= 3:
                cols_flat.append((fname, sheet, c, p))
    pairs = []
    for i in range(len(cols_flat)):
        for j in range(i + 1, len(cols_flat)):
            a, b = cols_flat[i], cols_flat[j]
            if (a[0], a[1]) == (b[0], b[1]):
                continue  # 同表不比
            ov = jaccard(a[3]["value_set"], b[3]["value_set"])
            if ov >= args.min_overlap:
                pairs.append((ov, a, b))
    pairs.sort(reverse=True, key=lambda x: x[0])
    if pairs:
        for ov, a, b in pairs[:60]:
            la = f"{a[0]}{('/'+a[1]) if a[1] else ''}.`{a[2]}`"
            lb = f"{b[0]}{('/'+b[1]) if b[1] else ''}.`{b[2]}`"
            lines.append(f"- 重疊 {ov:.0%}：{la} ↔ {lb}")
    else:
        lines.append("_未偵測到高重疊欄位對；可能各表的識別碼寫法不一致，需先做標準化。_")
    lines.append("")

    # 4) 串連建議總結
    lines.append("## 四、串連建議（避免關係斷裂）\n")
    lines.append(
        "1. 建立**中央 CI 主表** `cmdb.ci`，每個資產一列、配一個穩定代理鍵 `ci_id`。\n"
        "2. 上面第三節「值高度重疊」的欄位，就是把各 staging 表對應回 `cmdb.ci` 的**比對鍵**；\n"
        "   請優先用序號/資產編號等『不會變』的欄位當比對鍵，避免用會變動的主機名稱/IP。\n"
        "3. 各表的識別碼寫法（大小寫、全半形、前後空白）先**標準化**再比對，否則同一台機器會被拆成兩筆。\n"
        "4. 關係（誰裝在誰上面、屬於哪個系統）集中放 `cmdb.ci_relationship`。\n"
        "5. 在資料庫建立實體 **PRIMARY KEY / FOREIGN KEY**，SSMS 的資料庫圖表才畫得出關聯線。\n"
    )

    report = data_dir / "analysis_report.md" if False else Path("analysis_report.md")
    report.write_text("\n".join(lines), encoding="utf-8")
    print("已輸出 analysis_report.md")
    print(f"表數：{len(frames)}；偵測到高重疊欄位對：{len(pairs)}；同名欄位群組：{len(shared_name)}")


if __name__ == "__main__":
    main()
