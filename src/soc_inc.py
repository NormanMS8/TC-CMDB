"""SOC 資安 INC（E:\\資安INC整理）解析共用模組（DB 無關）。

把各通報週期的 merged_incidents.csv 解析成兩層：
  - 日誌列（logs）：每列一筆 WAF/防火牆/主機事件佐證，跨週期以 row_hash 去重。
  - 工單（tickets）：以「來源INC」分組彙整，一張工單一列。

欄位對應（merged_incidents.csv 的 ArcSight 事件版面）：
  來源=攻擊者位址/攻擊者主機名稱、目標=目標位址/目標主機名稱、設備(sensor)=設備位址/設備主機名稱。
  ⚠️ 三實體不同，設備多為偵測設備（sensor），對回 CI 時務必各自解析（延續 build_cmdb_model 的教訓）。

主機→CI 的解析交由各 loader（TCCMDB / ChatCMDB 表不同），本模組只提供 resolve_ci()
的通用比對邏輯（吃 mk2id / ip2id 兩個索引）。
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pandas as pd

from hostmatch import norm_host, ips_of

DEFAULT_DIR = Path("E:/資安INC整理")
PERIOD_RE = re.compile(r"(\d{7}-\d{7})")
INC_RE = re.compile(r"(INC\d+)")

# merged_incidents.csv 需要的欄位（以關鍵字容錯比對實際欄名）
FIELD_KEYS = {
    "inc_no":       ["來源INC"],
    "event_time":   ["結束時間"],
    "title":        ["名稱"],
    "protocol":     ["通訊協定"],
    "src_ip":       ["攻擊者位址"],
    "src_name":     ["攻擊者主機名稱"],
    "src_country":  ["攻擊者所在地"],
    "tgt_ip":       ["目標位址"],
    "tgt_name":     ["目標主機名稱"],
    "dev_ip":       ["設備位址"],
    "dev_name":     ["設備主機名稱"],
    "action":       ["設備動作"],
    "url":          ["要求URL"],
    "vendor":       ["設備供應商"],
    "severity":     ["設備嚴重程度"],
    "predict":      ["查修結果預判"],
}


def period_of(path: Path) -> str:
    for part in path.parts:
        m = PERIOD_RE.search(part)
        if m:
            return m.group(1)
    return "unknown"


def canonical_merged_files(root: Path) -> list[Path]:
    """找出各週期唯一的 merged_incidents.csv（同週期有多份複本時取最大檔）。"""
    cands: dict[str, Path] = {}
    for f in root.rglob("merged_incidents.csv"):
        p = period_of(f)
        if p == "unknown":
            continue
        if p not in cands or f.stat().st_size > cands[p].stat().st_size:
            cands[p] = f
    return [cands[k] for k in sorted(cands)]


def _resolve_cols(df: pd.DataFrame) -> dict[str, str | None]:
    out = {}
    for field, keys in FIELD_KEYS.items():
        col = next((c for c in df.columns if any(k in str(c) for k in keys)), None)
        out[field] = col
    return out


def _clean(v) -> str:
    v = str(v).strip()
    return "" if v in ("-", "nan", "NaN", "None") else v


def _first_ip(v) -> str:
    xs = ips_of(v)
    return xs[0] if xs else ""


def load_logs(root: Path = DEFAULT_DIR, verbose: bool = True) -> pd.DataFrame:
    """讀所有週期的 merged_incidents.csv → 去重後的日誌列 DataFrame。"""
    frames = []
    for f in canonical_merged_files(root):
        period = period_of(f)
        df = pd.read_csv(f, dtype=str, keep_default_na=False, encoding="utf-8-sig",
                         engine="python", on_bad_lines="skip")
        cm = _resolve_cols(df)
        if not cm["inc_no"]:
            if verbose:
                print(f"  [跳過] {f}（找不到 來源INC 欄）")
            continue
        out = pd.DataFrame({
            "inc_no":     df[cm["inc_no"]].map(_clean),
            "period":     period,
            "event_time": df[cm["event_time"]].map(_clean) if cm["event_time"] else "",
            "title":      df[cm["title"]].map(_clean) if cm["title"] else "",
            "protocol":   df[cm["protocol"]].map(_clean) if cm["protocol"] else "",
            "src_name":   df[cm["src_name"]].map(_clean) if cm["src_name"] else "",
            "src_ip":     df[cm["src_ip"]].map(_first_ip) if cm["src_ip"] else "",
            "src_country":df[cm["src_country"]].map(_clean) if cm["src_country"] else "",
            "tgt_name":   df[cm["tgt_name"]].map(_clean) if cm["tgt_name"] else "",
            "tgt_ip":     df[cm["tgt_ip"]].map(_first_ip) if cm["tgt_ip"] else "",
            "dev_name":   df[cm["dev_name"]].map(_clean) if cm["dev_name"] else "",
            "dev_ip":     df[cm["dev_ip"]].map(_first_ip) if cm["dev_ip"] else "",
            "action":     df[cm["action"]].map(_clean) if cm["action"] else "",
            "url":        (df[cm["url"]].map(_clean) if cm["url"] else "").str.slice(0, 400),
            "vendor":     df[cm["vendor"]].map(_clean) if cm["vendor"] else "",
            "severity":   df[cm["severity"]].map(_clean) if cm["severity"] else "",
            "predict":    df[cm["predict"]].map(_clean) if cm["predict"] else "",
        })
        out = out[out["inc_no"].str.startswith("INC")]
        frames.append(out)
        if verbose:
            print(f"  [讀入] {period}: {len(out)} 列（{f.name}）")
    if not frames:
        return pd.DataFrame()
    all_df = pd.concat(frames, ignore_index=True)

    def row_hash(r):
        key = "|".join([r["inc_no"], r["event_time"], r["src_ip"], r["tgt_ip"],
                        r["dev_name"], r["title"], r["url"]])
        return hashlib.md5(key.encode("utf-8")).hexdigest()

    all_df["row_hash"] = all_df.apply(row_hash, axis=1)
    before = len(all_df)
    all_df = all_df.drop_duplicates(subset=["row_hash"]).reset_index(drop=True)
    if verbose:
        print(f"  去重：{before} → {len(all_df)} 列")
    return all_df


def build_docx_map(root: Path = DEFAULT_DIR) -> dict[str, str]:
    """INC 號 → 通報單 docx 相對路徑（每個 INC*_attachment 夾一份）。"""
    out: dict[str, str] = {}
    for f in root.rglob("*.docx"):
        m = INC_RE.search(f.name)
        if m and m.group(1) not in out:
            try:
                out[m.group(1)] = str(f.relative_to(root))
            except ValueError:
                out[m.group(1)] = str(f)
    return out


def _distinct(series) -> str:
    vals = [v for v in dict.fromkeys(series) if v]
    return ",".join(vals[:20])


def build_tickets(logs: pd.DataFrame, docx_map: dict[str, str]) -> pd.DataFrame:
    """以來源INC分組 → 工單層。target_ci_id 由 loader 後續填入。"""
    rows = []
    for inc, g in logs.groupby("inc_no"):
        titles = g["title"].value_counts()
        rows.append({
            "inc_no": inc,
            "title": titles.index[0] if len(titles) else "",
            "period": g["period"].iloc[0],
            "event_count": len(g),
            "first_time": g["event_time"].replace("", pd.NA).dropna().min() or "",
            "last_time": g["event_time"].replace("", pd.NA).dropna().max() or "",
            "target_hosts": _distinct(g["tgt_name"]),
            "target_ips": _distinct(g["tgt_ip"]),
            "attacker_ips": _distinct(g["src_ip"]),
            "attacker_countries": _distinct(g["src_country"]),
            "actions": _distinct(g["action"]),
            "predict": (g["predict"].replace("", pd.NA).dropna().mode().iloc[0]
                        if g["predict"].replace("", pd.NA).notna().any() else ""),
            "docx_path": docx_map.get(inc, ""),
        })
    return pd.DataFrame(rows).sort_values("event_count", ascending=False).reset_index(drop=True)


def resolve_ci(name: str, ip: str, mk2id: dict[str, int], ip2id: dict[str, int]):
    """通用主機→CI：先標準化主機名比對，再以 IP 比對。回傳 (ci_id|None, match_key)。"""
    mk = norm_host(name)
    if mk and mk in mk2id:
        return mk2id[mk], mk
    if ip and ip in ip2id:
        return ip2id[ip], (mk or ip)
    return None, (mk or ip or "")
