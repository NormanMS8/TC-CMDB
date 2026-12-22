"""SOC 歷史人工答覆解析與知識庫（A 入庫 / B fill 歷史回覆沿用 共用）。

來源：各期「資安SOC事件與通報列表…已填查修結果.xlsx」（Sercurity Alert 版面）
      與「SOC通報彙整表…已填處理結果.xlsx」（彙整表版面）。

本模組只依賴 openpyxl，可單檔複製到 fill_query_result 旁一起使用。

答覆分類（kind）：
  machine : 由 classify_waf / 登入分類器可自動產生的制式標籤（WAF*、詢問*、重導向…）
  pending : 尚未收到回覆 / 未找到事件資訊 / 無INC csv檔 / 待回復…（未定案）
  noise   : 【待挑選】/【需人工複核】 等前版工具產生的待處理字串
  human   : 其餘＝人工自訂或人工修改過的回覆（知識庫只用這類）

知識庫比對鍵：
  pentest（答覆含 資安檢測/滲透/TDIAP）→ 嚴格鍵 (來源IP, 目標IP) 皆相符才可引用
  一般 human                          → 鍵 (目標IP, 正規化事件摘要)；同主機下可子字串退讓
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from pathlib import Path

from openpyxl import load_workbook

# ── 檔案探索 ─────────────────────────────────────────────────
ANSWER_GLOBS = ("*已填查修結果*.xlsx", "*已填處理結果*.xlsx", "*TDIAP已填*.xlsx")

# ── 正規化與分類 ─────────────────────────────────────────────
_WS = re.compile(r"\s+")
_PAREN = re.compile(r"[（(][^（()）]*[)）]")

# 機器可自動判定的制式標籤（正規化、統一「阻擋」後比對）
_MACHINE = {
    "攻擊可能成功", "後端拒絕,已阻擋", "後端主機不回應,已阻擋",
    "WAF重導向,已阻擋", "WAF已阻擋", "WAF直接丟棄,已阻擋",
    "重導向,已阻擋", "WAF重導向",
    "詢問帳號是否為服務所使用", "詢問是否為人為登入（多帳號嘗試）",
    "詢問是否為使用者登入錯誤", "無相關",
}
_PENDING_KW = ("尚未收到回覆", "未找到事件資訊", "無INCcsv檔", "收到本表",
               "待回復", "待回覆")
_NOISE_PREFIX = ("【待挑選】", "【需人工複核】")
_PENTEST_KW = ("資安檢測", "滲透", "TDIAP")


def normalize_answer(s) -> str:
    """去空白、統一『阻檔→阻擋』，用於鍵比對（非顯示）。"""
    if s is None:
        return ""
    return _WS.sub("", str(s)).replace("阻檔", "阻擋")


def normalize_summary(s) -> str:
    """事件摘要正規化：去括註（機關名等）、去空白。"""
    if s is None:
        return ""
    return _WS.sub("", _PAREN.sub("", str(s))).strip()


def classify_kind(answer) -> str:
    n = normalize_answer(answer)
    if not n:
        return "empty"
    if any(n.startswith(p) for p in _NOISE_PREFIX):
        return "noise"
    if any(k in n for k in _PENDING_KW):
        return "pending"
    if n in _MACHINE:
        return "machine"
    return "human"


def is_pentest_answer(answer) -> bool:
    return any(k in str(answer) for k in _PENTEST_KW)


# ── 版面對應 ─────────────────────────────────────────────────
#   (事件單號, 結果欄候選, 來源IP候選, 目標IP候選, 摘要候選)
_INC_COL = "事件單號"
_RESULT_CANDS = ("查修結果", "處理結果")
_SRC_CANDS = ("攻擊來源IP", "來源IP")
_TGT_CANDS = ("目標主機IP", "目的IP")
_SUM_CANDS = ("事件摘要", "通報名稱")


def _find_header(ws):
    for r in range(1, 7):
        row = next(ws.iter_rows(min_row=r, max_row=r, values_only=True))
        cols = {v: i for i, v in enumerate(row) if v}
        if _INC_COL in cols and any(c in cols for c in _RESULT_CANDS):
            return r, cols
    return None


def _pick(cols, cands):
    for c in cands:
        if c in cols:
            return cols[c]
    return None


def parse_file(path: Path) -> list[dict]:
    """回傳該檔所有 (inc, answer, kind, src_ip, tgt_ip, summary) 記錄。"""
    recs: list[dict] = []
    wb = load_workbook(path, read_only=True, data_only=True)
    try:
        for name in wb.sheetnames:
            ws = wb[name]
            h = _find_header(ws)
            if not h:
                continue
            hr, cols = h
            I = cols[_INC_COL]
            R = _pick(cols, _RESULT_CANDS)
            S = _pick(cols, _SUM_CANDS)
            SR = _pick(cols, _SRC_CANDS)
            TG = _pick(cols, _TGT_CANDS)

            def g(row, i):
                return (str(row[i]).strip() if i is not None and i < len(row)
                        and row[i] is not None else "")

            for row in ws.iter_rows(min_row=hr + 1, values_only=True):
                inc = g(row, I)
                ans = g(row, R)
                if not inc or not ans:
                    continue
                recs.append({
                    "inc": inc, "answer": ans, "kind": classify_kind(ans),
                    "src_ip": g(row, SR), "tgt_ip": g(row, TG),
                    "summary": g(row, S), "src_file": path.name,
                })
            break   # 一個檔只取第一個符合的分頁
    finally:
        wb.close()
    return recs


def find_answer_files(dirs, recursive: bool = False) -> list[Path]:
    out: list[Path] = []
    seen: set[Path] = set()
    for d in dirs:
        d = Path(d)
        if not d.exists():
            continue
        for pat in ANSWER_GLOBS:
            it = d.rglob(pat) if recursive else d.glob(pat)
            for p in it:
                if p.name.startswith("~$"):
                    continue
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    out.append(p)
    return sorted(out)


def load_records(dirs, exclude_paths=(), recursive: bool = False) -> list[dict]:
    excl = {Path(p).resolve() for p in exclude_paths}
    recs: list[dict] = []
    for f in find_answer_files(dirs, recursive=recursive):
        if f.resolve() in excl:
            continue
        try:
            recs.extend(parse_file(f))
        except Exception as e:  # 壞檔不致命
            print(f"[soc_answers] 跳過無法解析：{f.name}（{e}）")
    return recs


# ── 知識庫 ───────────────────────────────────────────────────
# ── 答覆分類（四類）────────────────────────────────────────────
CAT_HUMAN = "人為行為"      # 權限/登入/維運操作 → 不沿用，走自動判斷（可附歷史佐證）
CAT_A     = "A來源綁定"      # 納入黑名單/封鎖特定IP → 須來源IP+目標IP 相符
CAT_B     = "B滲透"          # 資安檢測/滲透/TDIAP → 須來源IP+目標IP 相符
CAT_C     = "C目標防護"      # 前後端分離/無影響/已阻擋… → 可跨來源（目標+行為）
_VALID_CATS = {CAT_HUMAN, CAT_A, CAT_B, CAT_C}

_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_HUMAN_KW = (
    "忘記密碼", "忘記帳號", "登入測試", "操作人員", "使用者連續", "使用者忘記",
    "維運人員", "演練", "既有登入機制", "正常操作", "正常安裝", "正常更新",
    "安裝新版", "移除舊版", "未重啟", "工作排程", "自動更新", "承商",
    "管理者群組", "管理權限", "管理群組", "管理者權限", "加入管理", "校時",
    "密碼未同步", "連續輸入密碼", "連續登入錯誤", "重設停用", "新增測試",
    "新增坪林", "變更密碼", "配合資訊室", "配合行政院", "金鑰", "Token",
    "sha256", "正常功能", "誤報", "VDI", "鎖定", "已配合調整", "登入失敗導致",
    "登入錯誤",
)


def keyword_category(ans: str) -> str:
    """無對照表時的關鍵字預設分類（與 answer_category.csv 產生邏輯一致）。"""
    s = str(ans)
    if any(k in s for k in _PENTEST_KW):
        return CAT_B
    if any(k in s for k in _HUMAN_KW):
        return CAT_HUMAN
    if "納入黑名單" in s or "加入黑名單" in s:
        return CAT_A
    if "惡意來源IP" in s or ("增加阻擋" in s and _IPV4.search(s)):
        return CAT_A
    return CAT_C


def load_categories(csv_path) -> dict[str, str]:
    """讀 answer_category.csv → {answer文字: category}。缺檔回空。"""
    import csv as _csv
    p = Path(csv_path)
    out: dict[str, str] = {}
    if not p.exists():
        return out
    with open(p, newline="", encoding="utf-8-sig") as f:
        for row in _csv.DictReader(f):
            ans = (row.get("answer") or "").strip()
            cat = (row.get("category") or "").strip()
            if ans and cat in _VALID_CATS:
                out[ans] = cat
    return out


def category_of(ans: str, cat_map: dict[str, str] | None) -> str:
    ans = str(ans)
    if cat_map:
        # 對照表以『去換行』後的文字為鍵（產表時換行已轉空白）
        c = cat_map.get(ans) or cat_map.get(ans.replace("\n", " "))
        if c:
            return c
    return keyword_category(ans)


class AnswerKB:
    """四類沿用知識庫（kind=='human'）。

      人為行為 → 不建庫、不沿用（走自動判斷，另以登入佐證補充）
      A/B      → 僅 (來源IP,目標IP) 皆相符才引用
      C        → 可另用 (目標IP,事件摘要) 跨來源沿用
    """

    def __init__(self, records: list[dict], cat_map: dict[str, str] | None = None):
        self.cat_map = cat_map or {}
        self.pair = defaultdict(lambda: defaultdict(Counter))   # (src,tgt)->sm->Counter (A/B/C)
        self.pair_any = defaultdict(Counter)                    # (src,tgt)->Counter
        self.c_byhost = defaultdict(lambda: defaultdict(Counter))  # tgt->sm->Counter (僅C)
        self.c_bytgt = defaultdict(Counter)                        # tgt->Counter (僅C，目標IP分類)
        self.human_rows = 0
        self.skipped_personnel = 0
        for r in records:
            if r["kind"] != "human":
                continue
            self.human_rows += 1
            cat = category_of(r["answer"], self.cat_map)
            if cat == CAT_HUMAN:
                self.skipped_personnel += 1
                continue                            # 人為行為不沿用
            src = (r["src_ip"] or "").strip()
            tgt = (r["tgt_ip"] or "").strip()
            sm = normalize_summary(r["summary"])
            ans = r["answer"]
            if src and tgt:
                self.pair[(src, tgt)][sm][ans] += 1
                self.pair_any[(src, tgt)][ans] += 1
            if cat == CAT_C and tgt:
                self.c_bytgt[tgt][ans] += 1          # 目標IP分類（不分摘要）
                if sm:
                    self.c_byhost[tgt][sm][ans] += 1

    @staticmethod
    def _top(counter):
        return counter.most_common(1)[0][0] if counter else None

    def lookup(self, tgt_ip: str, summary: str, src_ip: str = ""):
        """回傳 (answer, how)；無則 None。
        1) (來源IP,目標IP) 配對 → A/B/C 皆可；
        2) 無配對時 (目標IP,事件摘要) → 僅 C 類跨來源。"""
        src = (src_ip or "").strip()
        tgt = (tgt_ip or "").strip()
        sm = normalize_summary(summary)

        # 1) 同 (來源IP,目標IP)
        if src and tgt and (src, tgt) in self.pair:
            by = self.pair[(src, tgt)]
            if sm and sm in by:
                return self._top(by[sm]), "ip+summary"
            if sm:
                for stored, ctr in by.items():
                    if stored and (stored in sm or sm in stored):
                        return self._top(ctr), "ip+substr"
            return self._top(self.pair_any[(src, tgt)]), "ip-pair"

        # 2) C 類：同目標主機 + 事件摘要（跨來源）
        if tgt and sm and tgt in self.c_byhost:
            bh = self.c_byhost[tgt]
            if sm in bh:
                return self._top(bh[sm]), "C:summary"
            for stored, ctr in bh.items():
                if stored and (stored in sm or sm in stored):
                    return self._top(ctr), "C:substr"
        # 3) C 類：目標IP分類（該目標主機最常見的 C 類處置；來源分散的大量WAF事件）
        if tgt and tgt in self.c_bytgt:
            return self._top(self.c_bytgt[tgt]), "C:tgt"
        return None


def build_kb(dirs, exclude_paths=(), recursive: bool = False,
             cat_map=None) -> AnswerKB:
    return AnswerKB(load_records(dirs, exclude_paths, recursive), cat_map)


def answer_map(records: list[dict]) -> dict[str, str]:
    """{inc: 答覆}，同 INC 多筆時優先取 human。"""
    out: dict[str, str] = {}
    rank = {"human": 3, "machine": 2, "pending": 1}
    best_rank: dict[str, int] = {}
    for r in records:
        k = rank.get(r["kind"], 0)
        if r["inc"] not in out or k > best_rank.get(r["inc"], -1):
            out[r["inc"]] = r["answer"]
            best_rank[r["inc"]] = k
    return out


# ── 登入佐證（人為行為用）：同 來源IP+帳號 的歷史軌跡 ──────────────
_PERIOD_RE = re.compile(r"(\d{7}-\d{7})")


def build_login_history(merged_root, ans_map: dict[str, str],
                        exclude_period: str | None = None) -> dict:
    """掃各期 merged_incidents.csv，建 (來源IP, 帳號) → [(date, inc, answer, period)]。
    僅取 Windows 登入失敗事件（名稱含『登入失敗』且設備產品含 Microsoft Windows）。"""
    import pandas as pd
    root = Path(merged_root)
    canon: dict[str, Path] = {}
    for f in root.rglob("merged_incidents.csv"):
        m = _PERIOD_RE.search(str(f))
        key = m.group(1) if m else str(f)
        if key not in canon or f.stat().st_size > canon[key].stat().st_size:
            canon[key] = f
    want = ["來源INC", "結束時間", "名稱", "設備產品", "攻擊者位址", "目標使用者名稱"]
    idx: dict[tuple, dict] = defaultdict(dict)   # (ip,acct)->{inc:(date,period)}
    for period, f in canon.items():
        if exclude_period and period == exclude_period:
            continue
        try:
            d = pd.read_csv(f, encoding="utf-8-sig", dtype=str,
                            usecols=lambda c: c in want).fillna("")
        except Exception:
            continue
        if "名稱" not in d.columns:
            continue
        g = d[d["名稱"].str.contains("登入失敗", na=False) &
              d["設備產品"].str.contains("Microsoft Windows", na=False)]
        for row in g.itertuples(index=False):
            ip = getattr(row, "攻擊者位址", "") or ""
            acct = getattr(row, "目標使用者名稱", "") or ""
            inc = getattr(row, "來源INC", "") or ""
            date = (getattr(row, "結束時間", "") or "")[:10]
            if not (ip and acct and inc):
                continue
            cur = idx[(ip, acct)].get(inc)
            if cur is None or date < cur[0]:
                idx[(ip, acct)][inc] = (date, period)
    # 轉成排序後清單，附答覆
    out: dict[tuple, list] = {}
    for key, incs in idx.items():
        rows = [(d, inc, ans_map.get(inc, ""), p)
                for inc, (d, p) in incs.items()]
        rows.sort(key=lambda x: x[0])
        out[key] = rows
    return out


def format_login_evidence(hist: dict, src_ip: str, accounts) -> str:
    """同 來源IP+帳號 的歷史佐證字串；無則回空。"""
    src_ip = (src_ip or "").strip()
    if not src_ip:
        return ""
    seen = []
    for acct in {a.strip() for a in accounts if a and a.strip()}:
        seen += hist.get((src_ip, acct), [])
    if not seen:
        return ""
    seen = sorted({(d, inc, ans) for d, inc, ans, _ in seen})
    prior = next((a for _, _, a in reversed(seen) if a), "")
    head = seen[0]
    tail = f" 等{len(seen)}筆" if len(seen) > 1 else ""
    ev = f"（歷史同IP同帳號：{head[0]} {head[1]}{tail}"
    if prior:
        ev += f"，前次回覆:{prior[:40]}"
    return ev + "）"
