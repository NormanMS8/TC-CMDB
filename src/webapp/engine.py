"""TC-CMDB 關聯查詢引擎（唯讀）。

輸入一個關鍵字（IP / 主機名稱 / MAC / 網段 / 事件單號 / 任意關鍵字），
依下列步驟彙整兩個資料庫（tccmdb、ChatCMDB）的所有相關資訊：

1. 判型：ip / cidr / mac / ticket / keyword
2. 種子：找出輸入直接對到的主機識別（IP、主機名稱、MAC）
3. 延伸：在「身分來源」之間反覆延伸（最多 3 輪），例如
   Public IP → F5 VIP → 內網 IP → 主機名稱 → MAC → 其他 IP
4. 彙整：主機輪廓、來源對照、網路路徑、防火牆規則、SOC 事件、CMDB / ChatCMDB
5. 檢核：自動找出資料矛盾、過期、防護缺漏、未登記、對外曝險等問題

全部查詢都是 SELECT，不寫入任何資料。
"""
from __future__ import annotations

import datetime as dt
import decimal
import ipaddress
import re
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path

import pyodbc

SRC = Path(__file__).resolve().parents[1]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
from db import _odbc_str, load_conf  # noqa: E402

TCCMDB = "tccmdb"
CHATCMDB = "ChatCMDB"

# ---------------------------------------------------------------- 基本工具

IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
TICKET_RE = re.compile(r"^(INC|CTI|REQ|CHG)\d{6,}$", re.I)
CIDR_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$")
PLACEHOLDERS = {"", "-", "--", "n/a", "na", "none", "null", "nan", "hostname", "ip",
                "true", "false", "error", "x", "?", "無", "空"}

MAX_IPS = 16
MAX_HOSTS = 12
MAX_QUERY_LEN = 200
QUERY_TIMEOUT = 30
MIN_KEYWORD_LEN = 2


def q_ident(name: str) -> str:
    return "[" + name.replace("]", "]]") + "]"


def contains(value) -> str:
    """LIKE '%值%' 的參數：跳脫 SQL Server 的萬用字元，讓使用者輸入的 % _ [ 只當一般字元。"""
    s = str(value).replace("[", "[[]").replace("%", "[%]").replace("_", "[_]")
    return f"%{s}%"


def validate_query(q, *, field="查詢內容", max_len=MAX_QUERY_LEN) -> str:
    s = (q or "").strip()
    if not s:
        raise ValueError(f"請輸入{field}")
    if len(s) > max_len:
        raise ValueError(f"{field}太長（上限 {max_len} 字）")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        raise ValueError(f"{field}含有控制字元")
    return s


def norm_mac(s) -> str | None:
    if s is None:
        return None
    h = re.sub(r"[^0-9A-Fa-f]", "", str(s))
    if len(h) != 12:
        return None
    h = h.upper()
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def ips_in(s) -> list[str]:
    if s is None:
        return []
    out = []
    for m in IP_RE.findall(str(s)):
        try:
            ipaddress.IPv4Address(m)
            out.append(m)
        except ValueError:
            pass
    return out


def clean_host(s) -> str | None:
    if s is None:
        return None
    v = str(s).strip().strip(";").strip()
    if v.lower() in PLACEHOLDERS or len(v) < 3:
        return None
    if IP_RE.fullmatch(v):
        return None
    if re.match(r"^host-\d+-\d+-\d+-\d+$", v, re.I):  # 掃描自動命名，非真實主機名
        return None
    if " " in v or "\n" in v or len(v) > 64:
        return None
    return v.lower()


def jsonable(v):
    if isinstance(v, (dt.datetime, dt.date)):
        return v.isoformat(sep=" ") if isinstance(v, dt.datetime) else v.isoformat()
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, bytes):
        return v.hex()
    return v


def parse_date(s) -> dt.date | None:
    if s is None:
        return None
    if isinstance(s, dt.datetime):
        return s.date()
    if isinstance(s, dt.date):
        return s
    m = re.search(r"(\d{4})[/-](\d{1,2})[/-](\d{1,2})", str(s))
    if not m:
        return None
    try:
        return dt.date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def to_num(s) -> float | None:
    if s is None:
        return None
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(G|GB)?\s*(\(.*\))?\s*", str(s), re.I)
    return float(m.group(1)) if m else None


def word_re(term: str) -> re.Pattern:
    return re.compile(r"(?<![A-Za-z0-9_\-.])" + re.escape(term) + r"(?![A-Za-z0-9_\-]|\.\w)", re.I)


def ip_match(text, ip: str) -> bool:
    return ip in ips_in(text)


def readonly_conf() -> dict:
    """查詢網頁一律用唯讀帳號（db_conf.json 的 readonly_username / readonly_password）。

    匯入程式需要寫入權限，仍用 username / password；網頁不應拿到那組帳號。
    沒設定唯讀帳號時退回主帳號，並在啟動時提出警告。
    """
    conf = dict(load_conf())
    if conf.get("readonly_username") and conf.get("readonly_password"):
        conf["username"] = conf["readonly_username"]
        conf["password"] = conf["readonly_password"]
        conf["_readonly"] = True
    else:
        conf["_readonly"] = False
    return conf


class Db:
    """每個請求一組連線（tccmdb + ChatCMDB），用完即關。"""

    def __init__(self):
        conf = readonly_conf()
        self.conns = {}
        for name in (TCCMDB, CHATCMDB):
            try:
                cn = pyodbc.connect(_odbc_str(conf, name), timeout=10, autocommit=True)
                cn.timeout = QUERY_TIMEOUT  # 單一查詢逾時（秒），避免慢查詢拖住伺服器
                self.conns[name] = cn
            except pyodbc.Error as e:  # ChatCMDB 不存在時仍可運作
                self.conns[name] = None
                self.conn_error = f"{name}: {e}"

    def q(self, sql: str, params=(), db: str = TCCMDB) -> list[dict]:
        cn = self.conns.get(db)
        if cn is None:
            return []
        cur = cn.cursor()
        cur.execute(sql, list(params))
        if cur.description is None:
            return []
        cols = [d[0] for d in cur.description]
        return [{c: jsonable(v) for c, v in zip(cols, r)} for r in cur.fetchall()]

    def close(self):
        for cn in self.conns.values():
            try:
                cn and cn.close()
            except Exception:
                pass


# ---------------------------------------------------------------- 來源定義

PUBLIC_TABLE = "stg.[高公局雲端案_配置表_202604_Public_IP分配表]"
_public_first_col: str | None = None


def public_cols(db: Db) -> list[str]:
    """Public IP 分配表第一欄是一長串說明文字當欄名，動態取得。"""
    global _public_first_col
    if _public_first_col is None:
        rows = db.q("select name from sys.columns where object_id=object_id(?) order by column_id",
                    ["stg.高公局雲端案_配置表_202604_Public_IP分配表"])
        names = [r["name"] for r in rows if not r["name"].startswith("_")]
        _public_first_col = names[0] if names else "Unnamed_0"
    return [_public_first_col] + [f"Unnamed_{i}" for i in range(1, 13)]


# key: 來源代號；identity=True 代表可用來延伸身分
SOURCES = [
    dict(key="config", label="配置表-全區", db=TCCMDB, table="stg.[高公局雲端案_配置表_202604_全區]",
         ip_cols=["管理_IP", "IDRAC_IP_OoB", "VSAN_IP_vLAN_虛擬儲存區域網路", "Iscsi_IP_集中式儲存陣列", "vMotion_IP_虛擬機即時遷移"],
         host_cols=["主機名稱"], mac_cols=["MAC_address"], kw_cols=["主機名稱", "設備", "備註"],
         expand=dict(ip=["管理_IP"], host=["主機名稱"], mac=["MAC_address"]), identity=True),
    dict(key="netdev", label="配置表-全區網路設備", db=TCCMDB, table="stg.[高公局雲端案_配置表_202604_全區網路設備]",
         ip_cols=["管理_IP_mask", "IDRAC_IP_OoB", "VSAN_IP_vLAN", "Iscsi_IP", "vMotion_IP"],
         host_cols=["主機名稱"], mac_cols=[], kw_cols=["主機名稱", "設備", "網域名稱", "備註"],
         expand=dict(ip=[], host=["主機名稱"], mac=[]), identity=True),
    dict(key="dns", label="配置表-內網DNS服務需求表", db=TCCMDB, table="stg.[高公局雲端案_配置表_202604_內網DNS服務需求表]",
         ip_cols=["IP位址"], host_cols=["主機名稱"], mac_cols=[], kw_cols=["主機名稱", "tcloud_freeway_gov_tw", "備註"],
         expand=dict(ip=["IP位址"], host=["主機名稱"], mac=[]), identity=True),
    dict(key="public", label="配置表-Public IP分配表", db=TCCMDB, table=PUBLIC_TABLE,
         ip_cols=None, host_cols=["Unnamed_3", "Unnamed_7"], mac_cols=[], kw_cols=["Unnamed_3", "Unnamed_7", "Unnamed_8", "Unnamed_9"],
         expand=None, identity=True),
    dict(key="endpoint", label="配置表-端點案", db=TCCMDB, table="stg.[高公局雲端案_配置表_202604_端點案]",
         ip_cols=["Unnamed_1"], host_cols=["Unnamed_0"], mac_cols=[], kw_cols=["Unnamed_0", "Unnamed_2"],
         expand=dict(ip=["Unnamed_1"], host=["Unnamed_0"], mac=[]), identity=True),
    dict(key="pc_asset", label="電腦資產（神網）", db=TCCMDB, table="cmdb.pc_asset",
         ip_cols=["ip"], host_cols=["computer_name"], mac_cols=["mac"], kw_cols=["computer_name", "login_user", "owner"],
         expand=dict(ip=["ip"], host=["computer_name"], mac=["mac"]), identity=True),
    dict(key="arp", label="ArPro 探索", db=TCCMDB, table="cmdb.arp_discovery",
         ip_cols=["ip"], host_cols=[], mac_cols=["mac"], kw_cols=[],
         expand=dict(ip=["ip"], host=[], mac=["mac"]), identity=True),
    dict(key="syscat", label="系統別", db=TCCMDB, table="cmdb.host_system_category",
         ip_cols=["arp_ip", "asset_ip", "config_mgmt_ip"], host_cols=["asset_computer_name", "config_hostname", "host_raw"],
         mac_cols=[], kw_cols=["asset_computer_name", "config_hostname", "device_purpose", "system_category_raw"],
         expand=dict(ip=["arp_ip", "asset_ip", "config_mgmt_ip"], host=["asset_computer_name", "config_hostname"], mac=[]),
         identity=True),
    dict(key="scan", label="掃描結果清單", db=TCCMDB, table="stg.[掃描結果清單]",
         ip_cols=["IP", "名稱"], host_cols=["名稱"], mac_cols=["MAC_位址"], kw_cols=["名稱", "區域_用途"],
         expand=dict(ip=["IP"], host=["名稱"], mac=["MAC_位址"]), identity=True),
    dict(key="ci_inv", label="cmdb-ci-inventory", db=TCCMDB, table="stg.[cmdb_ci_inventory]",
         ip_cols=["IP_Address"], host_cols=["Name"], mac_cols=["MAC_Address"], kw_cols=["Name", "Area_or_Purpose"],
         text_cols=["Area_or_Purpose"],
         expand=dict(ip=["IP_Address"], host=["Name"], mac=["MAC_Address"]), identity=True),
    dict(key="ip_noreg", label="IP清單無資料、檢測有", db=TCCMDB, table="stg.[IP清單無資料_檢測有IP資料]",
         ip_cols=["IP", "名稱"], host_cols=[], mac_cols=["MAC_位址"], kw_cols=[],
         expand=None, identity=False),
    dict(key="ip_nodet", label="IP清單有資料、未檢測", db=TCCMDB, table="stg.[IP清單有資料_未檢測IP資料]",
         ip_cols=["IP"], host_cols=[], mac_cols=[], kw_cols=["名稱"], expand=None, identity=False),
    dict(key="change_log", label="配置表-異動紀錄", db=TCCMDB, table="stg.[高公局雲端案_配置表_202604_異動紀錄]",
         ip_cols=[], host_cols=[], mac_cols=[], kw_cols=["異動內容"], text_cols=["異動內容"],
         expand=None, identity=False),
    dict(key="cabling", label="線路清查", db=TCCMDB, table="stg.[線路清查_中央雲]",
         ip_cols=[], host_cols=["設備", "設備_1"], mac_cols=[], kw_cols=["設備", "設備_1"],
         expand=None, identity=False),
    dict(key="chat_server", label="ChatCMDB Server", db=CHATCMDB, table="CMDB.Server",
         ip_cols=["IPAddress"], host_cols=["Hostname", "FQDN"], mac_cols=[], kw_cols=["Hostname", "FQDN"],
         expand=None, identity=False),
    dict(key="chat_syscat", label="ChatCMDB 系統別", db=CHATCMDB, table="GOV.CISystemCategory",
         ip_cols=["ArpIP", "AssetIP", "ConfigMgmtIP"], host_cols=["AssetComputerName", "ConfigHostname", "HostRaw"],
         mac_cols=[], kw_cols=[], expand=None, identity=False),
]
SRC_BY_KEY = {s["key"]: s for s in SOURCES}

# 中央雲 / 本部月報（stg 原始 SOC 通報）
SOC_REPORT_TABLES = [
    "stg.[中央雲7月通報統計S11003066_SecurityIncidents]",
    "stg.[高公局本部7月通報_C0981109_SecurityIncidents]",
    "stg.[高公局本部7月通報_C0981109_排程工作]",
]
SOC_REPORT_MATCH_COLS = ["來源主機IP", "目標主機IP", "設備主機IP", "來源主機名稱", "目標主機名稱", "內容", "備註"]
SOC_REPORT_SHOW_COLS = ["單號", "發佈日期", "狀態", "風險等級", "通報類別", "通報名稱", "來源主機IP", "來源主機名稱",
                        "來源位置國家", "目標主機IP", "目標主機名稱", "設備動作", "設備主機名稱", "設備產品",
                        "發生次數", "內容", "建議措施"]


# ---------------------------------------------------------------- 實體

class Entity:
    def __init__(self):
        self.ips: set[str] = set()
        self.hosts: set[str] = set()   # 小寫
        self.macs: set[str] = set()    # AA:BB:...
        self.related_ips: set[str] = set()   # 備援端（不延伸）
        self.other_ips: set[str] = set()     # iDRAC/vMotion 等其他介面（不延伸）
        self.trace: list[str] = []
        self.capped = False

    def add_ip(self, ip, why=""):
        if not ip or ip in self.ips:
            return False
        if len(self.ips) >= MAX_IPS:
            self.capped = True
            return False
        self.ips.add(ip)
        if why:
            self.trace.append(f"IP {ip} ← {why}")
        return True

    def add_host(self, h, why=""):
        h = clean_host(h)
        if not h or h in self.hosts:
            return False
        if len(self.hosts) >= MAX_HOSTS:
            self.capped = True
            return False
        self.hosts.add(h)
        if why:
            self.trace.append(f"主機 {h} ← {why}")
        return True

    def add_mac(self, m, why="", shared=frozenset()):
        m = norm_mac(m)
        if not m or m in self.macs or m in shared:
            return False
        self.macs.add(m)
        if why:
            self.trace.append(f"MAC {m} ← {why}")
        return True

    def key(self):
        return (frozenset(self.ips), frozenset(self.hosts), frozenset(self.macs))


# ---------------------------------------------------------------- 快取

_cache: dict = {}
_cache_lock = threading.Lock()
CACHE_TTL = 300


def cached(key, loader):
    with _cache_lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return hit[1]
    val = loader()
    with _cache_lock:
        _cache[key] = (time.time(), val)
    return val


def shared_macs(db: Db) -> frozenset:
    """被 3 個以上 IP 共用的 MAC（例如 F5 VIP），不可拿來延伸身分。"""
    def load():
        rows = db.q("""
            select m, count(distinct ip) n from (
              select upper(replace(replace(replace(mac,':',''),'-',''),'.','')) m, ip from cmdb.arp_discovery
              union all select upper(replace(replace(replace([MAC_位址],':',''),'-',''),'.','')), IP from stg.[掃描結果清單]
              union all select upper(replace(replace(replace(MAC_Address,':',''),'-',''),'.','')), IP_Address from stg.cmdb_ci_inventory
              where CI_Class <> 'cmdb_ci_firewall_rule'
            ) x where m is not null and len(ltrim(rtrim(m)))=12 group by m having count(distinct ip) >= 3""")
        return frozenset(norm_mac(r["m"]) for r in rows if norm_mac(r["m"]))
    return cached("shared_macs", load)


# ---------------------------------------------------------------- 來源查詢

def _src_ip_cols(db, spec):
    if spec["key"] == "public":
        cols = public_cols(db)
        return [cols[0], cols[1], cols[2], cols[4], cols[5], cols[6]]
    return spec["ip_cols"] or []


def query_source(db: Db, spec: dict, ent: Entity | None = None, kw: str | None = None) -> list[dict]:
    """依實體（ip/host/mac）或關鍵字查一個來源，回傳列（附 _matched）。"""
    ip_cols = _src_ip_cols(db, spec)
    host_cols = spec.get("host_cols") or []
    mac_cols = spec.get("mac_cols") or []
    text_cols = spec.get("text_cols") or []
    conds, params = [], []

    if kw is not None:
        for c in dict.fromkeys(spec.get("kw_cols") or []):
            conds.append(f"{q_ident(c)} LIKE ?")
            params.append(contains(kw))
    else:
        for ip in sorted(ent.ips):
            for c in dict.fromkeys(ip_cols + text_cols):
                conds.append(f"{q_ident(c)} LIKE ?")
                params.append(contains(ip))
        for h in sorted(ent.hosts):
            for c in host_cols:
                conds.append(f"LOWER(LTRIM(RTRIM({q_ident(c)}))) = ?")
                params.append(h)
            for c in text_cols:
                conds.append(f"{q_ident(c)} LIKE ?")
                params.append(contains(h))
        for m in sorted(ent.macs):
            hexs = m.replace(":", "")
            for c in mac_cols:
                conds.append(f"UPPER(REPLACE(REPLACE(REPLACE({q_ident(c)},':',''),'-',''),'.','')) LIKE ?")
                params.append(contains(hexs))
    if not conds:
        return []
    order = "_row_num" if spec["table"].startswith("stg.") else "1"
    if spec["key"] in ("pc_asset", "arp"):
        order = "_row_num"
    sql = f"SELECT TOP 300 * FROM {spec['table']} WHERE " + " OR ".join(conds) + f" ORDER BY {order}"
    rows = db.q(sql, params, db=spec["db"])

    out = []
    for r in rows:
        if spec["key"] == "endpoint" and str(r.get("Unnamed_0", "")).lower() == "hostname":
            continue
        if spec["key"] == "ci_inv" and r.get("CI_Class") == "cmdb_ci_firewall_rule" and kw is None:
            # 防火牆規則型 CI 只在 Area_or_Purpose 文字命中時保留
            pass
        matched = []
        if kw is not None:
            matched.append(f"關鍵字:{kw}")
        else:
            for ip in ent.ips:
                if any(ip_match(r.get(c), ip) for c in ip_cols + text_cols):
                    matched.append(ip)
            for h in ent.hosts:
                if any(clean_host(r.get(c)) == h for c in host_cols) or \
                        any(r.get(c) and word_re(h).search(str(r.get(c))) for c in text_cols):
                    matched.append(h)
            for m in ent.macs:
                if any(norm_mac(r.get(c)) == m for c in mac_cols):
                    matched.append(m)
            if not matched:
                continue
        rec = {k: v for k, v in r.items() if k not in ("_imported_at",) and v not in (None, "")}
        rec["_matched"] = sorted(set(matched))
        out.append(rec)
    return out


def expand_from_rows(db: Db, spec: dict, rows: list[dict], ent: Entity, shared: frozenset):
    label = spec["label"]
    if spec["key"] == "public":
        cols = public_cols(db)
        tpe = [cols[0], cols[1], cols[2]]
        tch = [cols[4], cols[5], cols[6]]
        for r in rows:
            hit_tpe = any(ip in ips_in(r.get(c)) for c in tpe for ip in ent.ips) or clean_host(r.get(cols[3])) in ent.hosts
            hit_tch = any(ip in ips_in(r.get(c)) for c in tch for ip in ent.ips) or clean_host(r.get(cols[7])) in ent.hosts
            main, other, mh, oh = (tpe, tch, cols[3], cols[7]) if hit_tpe or not hit_tch else (tch, tpe, cols[7], cols[3])
            for c in main:
                for ip in ips_in(r.get(c)):
                    ent.add_ip(ip, f"{label}（{r.get(cols[8]) or ''}）")
            ent.add_host(r.get(mh), label)
            for c in other:
                ent.related_ips.update(ips_in(r.get(c)))
        return
    ex = spec.get("expand")
    if not ex:
        return
    for r in rows:
        if spec["key"] == "ci_inv" and r.get("CI_Class") == "cmdb_ci_firewall_rule":
            continue
        for c in ex.get("ip", []):
            for ip in ips_in(r.get(c)):
                ent.add_ip(ip, f"{label}.{c}")
        for c in ex.get("host", []):
            ent.add_host(r.get(c), f"{label}.{c}")
        for c in ex.get("mac", []):
            ent.add_mac(r.get(c), f"{label}.{c}", shared)
        if spec["key"] == "config":
            for c in spec["ip_cols"]:
                if c != "管理_IP":
                    ent.other_ips.update(ips_in(r.get(c)))


def resolve(db: Db, ent: Entity) -> dict[str, list[dict]]:
    """反覆延伸身分直到穩定，回傳各身分來源最後一次的查詢結果。"""
    shared = shared_macs(db)
    results = {}
    for _round in range(4):
        before = ent.key()
        for spec in SOURCES:
            if not spec["identity"]:
                continue
            rows = query_source(db, spec, ent)
            results[spec["key"]] = rows
            expand_from_rows(db, spec, rows, ent, shared)
        if ent.key() == before:
            break
    for spec in SOURCES:
        if not spec["identity"]:
            results[spec["key"]] = query_source(db, spec, ent)
    return results


# ---------------------------------------------------------------- 種子

def seed_keyword(db: Db, kw: str) -> tuple[Entity | None, list[dict]]:
    """關鍵字：找候選主機。精確主機名 → 直接合併；候選太多 → 回傳候選清單。"""
    kwl = kw.lower()
    cands = {}
    for spec in SOURCES:
        if not spec.get("kw_cols"):
            continue
        for r in query_source(db, spec, kw=kw):
            hosts = [clean_host(r.get(c)) for c in (spec.get("host_cols") or [])]
            hosts = [h for h in hosts if h]
            ips = []
            for c in _src_ip_cols(db, spec)[:3] if spec["key"] == "public" else (spec.get("expand") or {}).get("ip", spec.get("ip_cols") or []):
                ips += ips_in(r.get(c))
            purpose = next((r.get(c) for c in ("設備", "Unnamed_8", "device_purpose", "Area_or_Purpose", "區域_用途", "Unnamed_2", "異動內容")
                            if r.get(c)), "")
            for h in hosts or ([None] if ips else []):
                k = h or (ips[0] if ips else None)
                if not k:
                    continue
                c = cands.setdefault(k, {"host": h, "ips": set(), "purpose": set(), "sources": set()})
                c["ips"].update(ips[:3])
                if purpose:
                    c["purpose"].add(str(purpose)[:60])
                c["sources"].add(spec["label"])
    cand_list = [{"host": v["host"], "ips": sorted(v["ips"]), "purpose": sorted(v["purpose"])[:3],
                  "sources": sorted(v["sources"])} for v in cands.values()]
    cand_list.sort(key=lambda c: (c["host"] != kwl, -(len(c["sources"])), c["host"] or ""))
    exact = [c for c in cand_list if c["host"] and (c["host"] == kwl or re.fullmatch(re.escape(kwl) + r"[_\-.].*", c["host"]))]
    chosen = exact if any(c["host"] == kwl for c in exact) else (cand_list if len(cand_list) <= 3 else [])
    if not chosen:
        return None, cand_list[:200]
    ent = Entity()
    for c in chosen:
        if c["host"]:
            ent.add_host(c["host"], f"關鍵字 {kw}")
        else:
            for ip in c["ips"]:
                ent.add_ip(ip, f"關鍵字 {kw}")
    return ent, cand_list[:200]


def seed_ticket(db: Db, no: str) -> tuple[Entity, dict]:
    ent = Entity()
    tickets = db.q("select * from cmdb.soc_ticket where inc_no = ?", [no])
    logs = db.q("select top 500 * from cmdb.soc_inc_log where inc_no = ? order by event_time", [no])
    reports = []
    for t in SOC_REPORT_TABLES:
        try:
            reports += [dict(r, _table=t) for r in db.q(f"select * from {t} where [單號] = ?", [no])]
        except pyodbc.Error:
            pass
    for t in tickets:
        for ip in ips_in(t.get("target_ips")):
            ent.add_ip(ip, f"事件單 {no} 目標")
        for h in re.split(r"[,;\s]+", str(t.get("target_hosts") or "")):
            ent.add_host(h, f"事件單 {no} 目標")
    for r in reports:
        for ip in ips_in(r.get("目標主機IP")):
            ent.add_ip(ip, f"事件單 {no} 目標")
        ent.add_host(r.get("目標主機名稱"), f"事件單 {no} 目標")
        if not r.get("目標主機IP"):
            for ip in ips_in(r.get("來源主機IP")):
                if ipaddress.IPv4Address(ip).is_private:
                    ent.add_ip(ip, f"事件單 {no} 來源（內部）")
    detail = {"no": no, "tickets": tickets, "logs": logs[:200], "log_count": len(logs),
              "reports": [{k: v for k, v in r.items() if v not in (None, "") and not k.startswith("_imported")} for r in reports]}
    return ent, detail


# ---------------------------------------------------------------- CMDB / ChatCMDB

def cmdb_section(db: Db, ent: Entity, src: dict) -> dict:
    keys = sorted({*ent.ips, *ent.hosts})
    ci_ids = set()
    if keys:
        ph = ",".join("?" * len(keys))
        for r in db.q(f"select distinct ci_id from cmdb.ci_alias where lower(alias) in ({ph})", keys):
            ci_ids.add(r["ci_id"])
        for r in db.q(f"select ci_id from cmdb.ci where lower(match_key) in ({ph}) or lower(ci_name) in ({ph})", keys + keys):
            ci_ids.add(r["ci_id"])
    for k in ("pc_asset", "arp", "syscat"):
        for r in src.get(k, []):
            if r.get("matched_ci_id"):
                ci_ids.add(int(r["matched_ci_id"]))
    out = {"ci_ids": sorted(ci_ids), "cis": [], "aliases": [], "relationships": [], "unmatched": []}
    if not ci_ids:
        return out
    ids = sorted(ci_ids)
    ph = ",".join("?" * len(ids))
    out["cis"] = db.q(f"select * from cmdb.ci where ci_id in ({ph}) order by ci_id", ids)
    out["aliases"] = db.q(f"select * from cmdb.ci_alias where ci_id in ({ph}) order by ci_id, alias_type, alias", ids)
    out["relationships"] = db.q(f"""
        select r.*, p.ci_name parent_name, c.ci_name child_name
        from cmdb.ci_relationship r
        join cmdb.ci p on p.ci_id=r.parent_ci_id join cmdb.ci c on c.ci_id=r.child_ci_id
        where r.parent_ci_id in ({ph}) or r.child_ci_id in ({ph})""", ids + ids)
    out["unmatched"] = db.q(f"select * from cmdb.unmatched_host where ci_id in ({ph})", ids)
    return out


def chat_section(db: Db, ent: Entity) -> dict:
    if db.conns.get(CHATCMDB) is None:
        return {"available": False}
    ips, hosts = sorted(ent.ips), sorted(ent.hosts)
    keys = ips + hosts
    ciids = set()
    if keys:
        ph = ",".join("?" * len(keys))
        q = lambda s, p: db.q(s, p, db=CHATCMDB)
        if ips:
            for r in q(f"select CIID from CMDB.Server where IPAddress in ({','.join('?' * len(ips))})", ips):
                ciids.add(r["CIID"])
        if hosts:
            for r in q(f"select CIID from CMDB.Server where lower(Hostname) in ({','.join('?' * len(hosts))})", hosts):
                ciids.add(r["CIID"])
        for r in q(f"select CIID from CMDB.CIDataSource where lower(ExternalID) in ({ph})", keys):
            ciids.add(r["CIID"])
        for r in q(f"select CIID from CMDB.CI where lower(CIName) in ({ph})", keys):
            ciids.add(r["CIID"])
    out = {"available": True, "ciids": sorted(ciids), "cis": [], "servers": [], "vms": [], "sources": [],
           "assets": [], "relationships": [], "syscat": []}
    if not ciids:
        return out
    ids = sorted(ciids)
    ph = ",".join("?" * len(ids))
    q = lambda s, p=ids: db.q(s, p, db=CHATCMDB)
    out["cis"] = q(f"""select c.*, cl.ClassName from CMDB.CI c left join CMDB.CIClass cl on cl.CIClassID=c.CIClassID
                       where c.CIID in ({ph}) order by c.CIID""")
    out["servers"] = q(f"select * from CMDB.Server where CIID in ({ph})")
    out["vms"] = q(f"select * from CMDB.VirtualMachine where CIID in ({ph})")
    out["sources"] = q(f"""select s.*, d.SourceCode, d.SourceName from CMDB.CIDataSource s
                           left join CMDB.DataSource d on d.DataSourceID=s.DataSourceID where s.CIID in ({ph})""")
    out["assets"] = q(f"""select a.* from ASSET.Asset a join CMDB.CI c on c.AssetID=a.AssetID where c.CIID in ({ph})""")
    out["relationships"] = q(f"""select r.*, t.RelationshipName, p.CIName ParentName, ch.CIName ChildName
                                 from CMDB.Relationship r left join CMDB.RelationshipType t on t.RelationshipTypeID=r.RelationshipTypeID
                                 join CMDB.CI p on p.CIID=r.ParentCIID join CMDB.CI ch on ch.CIID=r.ChildCIID
                                 where r.ParentCIID in ({ph}) or r.ChildCIID in ({ph})""", ids + ids)
    out["syscat"] = q(f"select * from GOV.CISystemCategory where CIID in ({ph})")
    for k in ("cis", "servers", "vms", "sources", "assets", "relationships", "syscat"):
        out[k] = [{kk: vv for kk, vv in r.items() if vv not in (None, "")} for r in out[k]]
    return out


# ---------------------------------------------------------------- 防火牆

def firewall_rules(db: Db) -> list[dict]:
    """把續行（Rule_ID 空白）併回所屬規則，回傳規則清單。"""
    def load():
        rows = db.q("select * from stg.[防火牆規則清單_中央雲] order by _row_num")
        rules, cur = [], None
        for r in rows:
            if (r.get("Rule_ID") or "").strip():
                cur = {"rule_id": r["Rule_ID"].strip(), "name": r.get("Name"), "src_zones": [], "dst_zones": [],
                       "src": [], "dst": [], "ports": [], "src_ports": [], "action": r.get("Action"),
                       "time": r.get("Time"), "logging": r.get("Logging"), "comments": r.get("Comments"),
                       "row": r.get("_row_num")}
                rules.append(cur)
            if cur is None:
                continue
            for k, col in (("src_zones", "Source_Zones"), ("dst_zones", "Dest_Zones"), ("src", "Source"),
                           ("dst", "Destination"), ("ports", "Dest_Ports"), ("src_ports", "Source_Ports")):
                v = (r.get(col) or "").strip()
                if v:
                    for part in re.split(r"[;\n]+", v):
                        part = part.strip()
                        if part and part not in cur[k]:
                            cur[k].append(part)
            if r.get("Comments") and not cur.get("comments"):
                cur["comments"] = r["Comments"]
        return rules
    return cached("fw_rules", load)


def _member_match(member: str, ent: Entity):
    m = member.strip()
    ml = m.lower()
    if ml in ent.hosts:
        return "名稱", m
    if IP_RE.fullmatch(m) and m in ent.ips:
        return "IP", m
    if CIDR_RE.match(m):
        try:
            net = ipaddress.ip_network(m, strict=False)
            if net.prefixlen < 8:
                return None
            for ip in ent.ips:
                if ipaddress.IPv4Address(ip) in net:
                    return "網段", f"{ip} ∈ {m}"
        except ValueError:
            return None
    rm = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3})\s*-\s*((?:\d{1,3}\.){3}\d{1,3})", m)
    if rm:
        try:
            a, b = ipaddress.IPv4Address(rm.group(1)), ipaddress.IPv4Address(rm.group(2))
            for ip in ent.ips:
                if a <= ipaddress.IPv4Address(ip) <= b:
                    return "範圍", f"{ip} ∈ {m}"
        except ValueError:
            return None
    return None


def firewall_section(db: Db, ent: Entity) -> list[dict]:
    out = []
    for rule in firewall_rules(db):
        roles, hits = [], []
        for side, label in (("src", "來源"), ("dst", "目的")):
            for mem in rule[side]:
                mm = _member_match(mem, ent)
                if mm:
                    roles.append(label)
                    hits.append({"side": label, "member": mem, "type": mm[0], "detail": mm[1]})
        if hits:
            out.append(dict(rule, roles=sorted(set(roles)), hits=hits))
    return out


# ---------------------------------------------------------------- SOC

def _in_clause(col, values):
    return f"{col} in ({','.join('?' * len(values))})", list(values)


def soc_section(db: Db, ent: Entity, ci_ids: list[int]) -> dict:
    ips, hosts = sorted(ent.ips), sorted(ent.hosts)
    out = {"target": None, "source": None, "tickets": [], "reports": [], "incidents": []}

    def where(ip_col, name_col, ci_col):
        parts, params = [], []
        if ci_ids:
            s, p = _in_clause(ci_col, ci_ids); parts.append(s); params += p
        if ips:
            s, p = _in_clause(ip_col, ips); parts.append(s); params += p
        if hosts and name_col:
            s, p = _in_clause(f"lower({name_col})", hosts); parts.append(s); params += p
        return (" OR ".join(parts), params) if parts else (None, [])

    for role, (ipc, namec, cic) in (("target", ("tgt_ip", "tgt_name", "target_ci_id")),
                                    ("source", ("src_ip", "src_name", "source_ci_id"))):
        w, p = where(ipc, namec, cic)
        if not w:
            continue
        base = f"from cmdb.soc_inc_log where ({w})"
        tot = db.q(f"select count(*) n, count(distinct inc_no) tickets, min(event_time) first_time, max(event_time) last_time {base}", p)[0]
        if not tot["n"]:
            continue
        peer_ip, peer_ct = ("src_ip", "src_country") if role == "target" else ("tgt_ip", "tgt_name")
        out[role] = {
            "summary": tot,
            "by_action": db.q(f"select coalesce(nullif(action,''),'(空白)') action, count(*) n {base} group by coalesce(nullif(action,''),'(空白)') order by n desc", p),
            "by_severity": db.q(f"select coalesce(nullif(severity,''),'(空白)') severity, count(*) n {base} group by coalesce(nullif(severity,''),'(空白)') order by n desc", p),
            "by_title": db.q(f"""select top 25 title, count(*) n, count(distinct inc_no) tickets,
                                 sum(case when action like '%block%' or action like '%drop%' or action like '%deny%' then 1 else 0 end) blocked,
                                 min(event_time) first_time, max(event_time) last_time
                                 {base} group by title order by n desc""", p),
            "by_peer": db.q(f"""select top 25 {peer_ip} peer, max({peer_ct}) extra, count(*) n, count(distinct inc_no) tickets,
                                min(event_time) first_time, max(event_time) last_time
                                {base} group by {peer_ip} order by n desc""", p),
            "by_month": db.q(f"select left(convert(varchar(19), event_time, 120), 7) month, count(*) n {base} group by left(convert(varchar(19), event_time, 120), 7) order by month", p),
            "top_urls": db.q(f"select top 15 url, count(*) n {base} and url is not null and url <> '' group by url order by n desc", p),
        }

    # 事件單（目標或攻擊者）
    conds, params = [], []
    if ci_ids:
        s, p = _in_clause("target_ci_id", ci_ids); conds.append(s); params += p
    for ip in ips:
        conds += ["target_ips like ?", "attacker_ips like ?"]; params += [contains(ip), contains(ip)]
    for h in hosts:
        conds.append("lower(target_hosts) like ?"); params.append(contains(h))
    if conds:
        rows = db.q("select top 1000 * from cmdb.soc_ticket where " + " OR ".join(conds) + " order by last_time desc", params)
        for r in rows:
            role = []
            if (r.get("target_ci_id") in ci_ids) or any(ip_match(r.get("target_ips"), ip) for ip in ips) or \
                    any(word_re(h).search(str(r.get("target_hosts") or "")) for h in hosts):
                role.append("目標")
            if any(ip_match(r.get("attacker_ips"), ip) for ip in ips):
                role.append("攻擊來源")
            if role:
                r["role"] = role
                out["tickets"].append(r)

    # 月報原始通報（stg）
    for t in SOC_REPORT_TABLES:
        conds, params = [], []
        for term in ips + hosts:
            for c in SOC_REPORT_MATCH_COLS:
                conds.append(f"{q_ident(c)} LIKE ?"); params.append(contains(term))
        if not conds:
            break
        try:
            rows = db.q(f"select top 300 * from {t} where " + " OR ".join(conds), params)
        except pyodbc.Error:
            continue
        for r in rows:
            hit = [ip for ip in ips if any(ip_match(r.get(c), ip) for c in SOC_REPORT_MATCH_COLS)] + \
                  [h for h in hosts if any(r.get(c) and word_re(h).search(str(r.get(c))) for c in SOC_REPORT_MATCH_COLS)]
            if hit:
                rec = {c: r.get(c) for c in SOC_REPORT_SHOW_COLS if r.get(c) not in (None, "")}
                rec["_table"] = t
                rec["_matched"] = hit
                out["reports"].append(rec)

    # 正規化後的 security_incident
    conds, params = [], []
    if ci_ids:
        for col in ("source_ci_id", "target_ci_id", "device_ci_id"):
            s, p = _in_clause(col, ci_ids); conds.append(s); params += p
    if ips:
        for col in ("source_ip", "target_ip", "device_ip"):
            s, p = _in_clause(col, ips); conds.append(s); params += p
    if conds:
        out["incidents"] = db.q("select top 500 * from cmdb.security_incident where " + " OR ".join(conds), params)
    return out


# ---------------------------------------------------------------- 主機輪廓 / 對照表

COMPARE_FIELDS = ["主機名稱", "IP", "MAC", "作業系統", "CPU", "記憶體", "磁碟", "實體/虛擬", "網路區域", "vLAN",
                  "用途", "系統別", "位置", "保管人", "維護廠商", "網域", "交換器", "最後回報/上線"]

COMPARE_MAP = {
    "config": {"主機名稱": "主機名稱", "IP": "管理_IP", "MAC": "MAC_address", "作業系統": "OS",
               "CPU": "實體CPU_虛擬子機CPU", "記憶體": "實體記憶體_虛擬子機記憶體", "磁碟": "實體_虛擬子機HDD",
               "實體/虛擬": "實_虛", "網路區域": "網路區域", "vLAN": "vLAN_管理", "用途": "設備", "位置": "Unnamed_0"},
    "dns": {"主機名稱": "主機名稱", "IP": "IP位址", "作業系統": "運行作業系統_版本", "位置": "設備位置",
            "保管人": "設備保管人", "維護廠商": "維護廠商"},
    "endpoint": {"主機名稱": "Unnamed_0", "IP": "Unnamed_1", "用途": "Unnamed_2", "作業系統": "Unnamed_3"},
    "pc_asset": {"主機名稱": "computer_name", "IP": "ip", "MAC": "mac", "作業系統": "os", "CPU": "cpu_count",
                 "記憶體": "memory_gb", "磁碟": "disk", "位置": "site", "保管人": "owner", "網域": "domain",
                 "最後回報/上線": "report_time"},
    "arp": {"IP": "ip", "MAC": "mac", "位置": "site", "交換器": "switch_name", "最後回報/上線": "last_online_time"},
    "scan": {"IP": "IP", "MAC": "MAC_位址", "用途": "區域_用途"},
    "ci_inv": {"IP": "IP_Address", "MAC": "MAC_Address", "用途": "Area_or_Purpose"},
    "syscat": {"主機名稱": "config_hostname", "IP": "config_mgmt_ip", "用途": "device_purpose",
               "網路區域": "network_zone", "系統別": "system_category_raw"},
    "chat_server": {"主機名稱": "Hostname", "IP": "IPAddress", "作業系統": "OSType", "CPU": "CPUCount",
                    "記憶體": "MemoryGB", "實體/虛擬": "PhysicalVirtual"},
}


def _norm_for_compare(field, v):
    s = str(v).strip().strip(";").strip()
    if field == "MAC":
        return norm_mac(s) or s.upper()
    if field == "記憶體":
        n = to_num(s)
        return f"{n:g}" if n is not None else s.lower()
    if field == "CPU":
        n = to_num(s)
        return f"{n:g}" if n is not None else s.lower()
    if field == "實體/虛擬":
        sl = s.lower()
        return "虛擬" if ("虛" in s or "virtual" in sl) else ("實體" if ("實" in s or "physical" in sl) else sl)
    if field == "IP":
        return ",".join(ips_in(s)) or s
    return s.lower()


def compare_table(src: dict, public_rows: list[dict], pub_cols: list[str]) -> list[dict]:
    rows = []
    for field in COMPARE_FIELDS:
        values = {}
        for key, fmap in COMPARE_MAP.items():
            col = fmap.get(field)
            if not col:
                continue
            vals = []
            for r in src.get(key, []):
                if key == "ci_inv" and r.get("CI_Class") == "cmdb_ci_firewall_rule":
                    continue
                v = r.get(col)
                if v in (None, "") or str(v).strip().lower() in PLACEHOLDERS:
                    continue
                v = str(v).strip().strip(";").strip()
                if field == "MAC":
                    v = norm_mac(v) or v
                if v not in vals:
                    vals.append(v)
            if vals:
                values[SRC_BY_KEY[key]["label"]] = vals
        if field in ("主機名稱", "用途", "IP"):
            idx = {"主機名稱": 3, "用途": 8, "IP": 1}[field]
            vals = []
            for r in public_rows:
                v = r.get(pub_cols[idx])
                if v not in (None, "") and str(v).strip() not in ("-",) and str(v).strip() not in vals:
                    vals.append(str(v).strip())
            if vals:
                values[SRC_BY_KEY["public"]["label"]] = vals
        if not values:
            continue
        details = _conflicts(field, src)
        rows.append({"field": field, "values": values, "conflict": bool(details), "conflict_details": details})
    return rows


# 矛盾檢查：MAC 依「同一個 IP」比、CPU/記憶體依「同一台主機」比、實體/虛擬整體比
_MAC_PAIRS = [("config", "管理_IP", "MAC_address"), ("pc_asset", "ip", "mac"), ("arp", "ip", "mac"),
              ("scan", "IP", "MAC_位址"), ("ci_inv", "IP_Address", "MAC_Address")]
_SPEC_COLS = {"CPU": [("config", "主機名稱", "實體CPU_虛擬子機CPU"), ("pc_asset", "computer_name", "cpu_count"),
                      ("chat_server", "Hostname", "CPUCount")],
              "記憶體": [("config", "主機名稱", "實體記憶體_虛擬子機記憶體"), ("pc_asset", "computer_name", "memory_gb"),
                      ("chat_server", "Hostname", "MemoryGB")]}


def _host_key(h):
    h = clean_host(h)
    return h.replace("_", "-") if h else None


def _conflicts(field: str, src: dict) -> list[str]:
    groups = defaultdict(lambda: defaultdict(set))  # key -> normalized value -> {source labels}
    if field == "MAC":
        for key, ipc, mc in _MAC_PAIRS:
            for r in src.get(key, []):
                m = norm_mac(r.get(mc))
                for ip in ips_in(r.get(ipc)):
                    if m:
                        groups[ip][m].add(SRC_BY_KEY[key]["label"])
    elif field in _SPEC_COLS:
        for key, hc, vc in _SPEC_COLS[field]:
            for r in src.get(key, []):
                hk, v = _host_key(r.get(hc)), to_num(r.get(vc))
                if hk and v is not None:
                    groups[hk][f"{v:g}"].add(SRC_BY_KEY[key]["label"])
    elif field == "實體/虛擬":
        for key, col in (("config", "實_虛"), ("chat_server", "PhysicalVirtual")):
            for r in src.get(key, []):
                if r.get(col):
                    groups["*"][_norm_for_compare(field, r[col])].add(SRC_BY_KEY[key]["label"])
    out = []
    for k, vals in groups.items():
        if len(vals) > 1:
            desc = "；".join(f"{'、'.join(sorted(s))}：{v}" for v, s in vals.items())
            out.append(desc if k == "*" else f"{k} → {desc}")
    return out


def pick(src: dict, order: list[tuple[str, str]]):
    for key, col in order:
        for r in src.get(key, []):
            v = r.get(col)
            if v not in (None, "") and str(v).strip().lower() not in PLACEHOLDERS:
                return str(v).strip().strip(";")
    return None


def network_paths(public_rows: list[dict], cols: list[str]) -> list[dict]:
    paths = []
    for r in public_rows:
        g = lambda i: (str(r.get(cols[i])).strip() if r.get(cols[i]) not in (None, "") else None)
        clean = lambda v: None if v in (None, "-", "") else v
        paths.append({
            "purpose": g(8), "url": g(9), "status": g(10), "cert_expiry": g(11), "note": g(12),
            "taipei": {"public": clean(g(0)), "lan": clean(g(1)), "vip": clean(g(2)), "host": clean(g(3))},
            "taichung": {"public": clean(g(4)), "lan": clean(g(5)), "vip": clean(g(6)), "host": clean(g(7))},
        })
    return paths


# ---------------------------------------------------------------- 檢核

def findings(ent: Entity, src: dict, cmdb: dict, chat: dict, fw: list, soc: dict, paths: list, compare: list,
             db: Db) -> list[dict]:
    F = []
    add = lambda sev, title, detail="", cat="資料品質": F.append({"severity": sev, "title": title, "detail": detail, "category": cat})
    today = dt.date.today()

    known = any(src.get(k) for k in ("config", "dns", "public", "pc_asset", "syscat", "endpoint", "netdev"))
    seen = any(src.get(k) for k in ("scan", "arp", "ci_inv", "ip_noreg"))
    if not known and not seen and not cmdb["ci_ids"] and not soc.get("tickets") and not fw:
        add("info", "所有資料來源都查不到這個目標", "可能是外部 IP，或尚未匯入的資料。", "概況")
        return F
    if not known and seen:
        add("high", "網路上看得到，但資產清單沒有登記",
            "只出現在掃描、ArPro 或 ci-inventory，配置表、電腦資產、系統別都沒有。", "資產登記")
    if src.get("ip_noreg"):
        add("high", "列在「IP 清單無資料、檢測有 IP 資料」", "掃描發現、但 IP 清單沒有登記。", "資產登記")
    if src.get("ip_nodet"):
        add("medium", "列在「IP 清單有資料、未檢測 IP 資料」", "清單上有登記，但掃描沒看到，可能已下線或未開機。", "資產登記")

    # 重複 CI
    real = [c for c in cmdb["cis"] if (c.get("ci_type") or "") != "DISCOVERED"]
    if len(cmdb["cis"]) > 1:
        names = "、".join(f"{c['ci_id']}（{c['ci_name']}）" for c in cmdb["cis"])
        add("medium", f"tccmdb 有 {len(cmdb['cis'])} 筆 CI 指向同一目標", names, "CMDB")
    if cmdb["ci_ids"] and not cmdb["relationships"]:
        add("low", "CMDB 裡沒有任何 CI 關係", "ci_relationship 沒有這些 CI 的上下游。", "CMDB")
    disc = [c for c in cmdb["cis"] if (c.get("ci_type") or "") == "DISCOVERED"]
    if disc and not real:
        add("medium", "只有 SOC 事件建出的 DISCOVERED CI", "尚未對應到正式資產。", "CMDB")

    # 對照表矛盾
    for row in compare:
        if row["conflict"] and row["field"] != "實體/虛擬":  # 實體/虛擬另由 ChatCMDB 檢查回報
            sev = "medium" if row["field"] == "MAC" else "low"
            what = "同一個 IP 的 MAC" if row["field"] == "MAC" else f"同一台主機的{row['field']}"
            add(sev, f"各來源記載的{what}不一致", "\n".join(row["conflict_details"]))

    # 過期
    ref = cached("pc_max", lambda: parse_date((db.q("select max(report_time) m from cmdb.pc_asset") or [{}])[0].get("m")))
    for r in src.get("pc_asset", []):
        d = parse_date(r.get("report_time"))
        if d and ref and (ref - d).days > 30:
            add("medium", f"神網 {r.get('computer_name')} 最後回報 {d}，比這批資料舊 {(ref - d).days} 天",
                "agent 可能已停止，或主機已下線 / 重建。", "時效")
    arp_ref = cached("arp_max", lambda: max([parse_date(r["t"]) for r in db.q("select last_online_time t from cmdb.arp_discovery") if parse_date(r["t"])] or [None]))
    for r in src.get("arp", []):
        d = parse_date(r.get("last_online_time"))
        if d and arp_ref and (arp_ref - d).days > 60:
            add("low", f"ArPro 看到 {r.get('ip')} 的最後上線是 {d}", f"比 ArPro 資料中最新的時間舊 {(arp_ref - d).days} 天。", "時效")

    # 防護
    prot_cols = {"VANS": "VANS", "GCB_Rapix": "GCB", "EDR_XENSORS": "EDR", "DSM_Deep_Security": "Deep Security", "Arpro": "ArPro"}
    for r in src.get("config", []):
        if "虛擬" not in str(r.get("實_虛", "")) and "實體" in str(r.get("實_虛", "")):
            continue
        bad = []
        for c, name in prot_cols.items():
            v = str(r.get(c, "")).strip()
            if v.lower() in ("true", "v", "o", "是", "已安裝"):
                continue
            bad.append(f"{name}={v or '空白'}")
        if bad:
            name = r.get("主機名稱") or r.get("設備") or r.get("管理_IP")
            add("high" if src.get("public") else "medium", f"{name} 端點防護不完整", "、".join(bad), "防護")
    for r in src.get("endpoint", []):
        if str(r.get("報表回報", "")).lower() == "false":
            add("medium", f"端點案：{r.get('Unnamed_0')} 報表未回報", "", "防護")

    # 對外曝險
    os_text = " ".join(str(r.get("os") or "") for r in src.get("pc_asset", [])) + " " + \
              " ".join(str(r.get("OS") or "") for r in src.get("config", []))
    live = [p for p in paths if p["status"] and "服務" in p["status"]]
    if live:
        add("info", f"對外提供服務（{len(live)} 個 Public IP）",
            "、".join(f"{p['taipei']['public'] or p['taichung']['public']} {p['purpose'] or ''}" for p in live), "曝險")
        if "windows" in os_text.lower():
            add("high", "對外服務主機是 Windows",
                "留意 IIS / ASP.NET（.NET Framework）類漏洞，例如 NemesIIS（CVE-2026-142748），確認已套用最新修補。", "曝險")
    for p in paths:
        d = parse_date(p.get("cert_expiry"))
        if d:
            days = (d - today).days
            if days < 0:
                add("high", f"憑證已過期（{d}）", p.get("purpose") or "", "曝險")
            elif days <= 90:
                add("medium", f"憑證 {days} 天後到期（{d}）", p.get("purpose") or "", "曝險")

    # ChatCMDB 實體/虛擬
    cfg_virtual = any("虛擬" in str(r.get("實_虛", "")) for r in src.get("config", [])) or \
        any("vm" in str(r.get("CI_Class", "")).lower() for r in src.get("ci_inv", []))
    for s in chat.get("servers", []) if chat else []:
        if cfg_virtual and str(s.get("PhysicalVirtual", "")).lower() == "physical":
            add("medium", f"ChatCMDB 把 CI {s['CIID']} 標成 Physical", "配置表 / ci-inventory 顯示是虛擬機。", "CMDB")

    # SOC
    t = soc.get("target")
    if t:
        alerted = sum(x["n"] for x in t["by_action"] if not re.search(r"block|drop|deny", x["action"], re.I))
        total = t["summary"]["n"]
        add("info", f"SOC：被當成目標 {total:,} 筆事件、{t['summary']['tickets']} 張單",
            f"{t['summary']['first_time']} ～ {t['summary']['last_time']}", "資安事件")
        if alerted:
            add("medium", f"有 {alerted:,} 筆事件只有告警、沒有阻擋",
                "建議確認 WAF / IPS 對應簽章是否仍在偵測（transparent）模式。", "資安事件")
    s = soc.get("source")
    if s:
        add("high" if s["summary"]["n"] > 0 else "info",
            f"SOC：這個目標本身是事件來源 {s['summary']['n']:,} 筆",
            "內部主機發起可疑連線，需確認是否為合法行為（弱掃、備份）或已遭入侵。", "資安事件")

    # 防火牆
    for r in fw:
        if any(re.search(r"\b(tst|test|temp|tmp)\b|測試|暫時", f"{r.get('name')} {r.get('comments') or ''}", re.I) for _ in [0]):
            add("low", f"防火牆規則 {r['rule_id']}「{r.get('name')}」看起來是測試或暫時規則", "確認是否仍需要。", "防火牆")
        if "目的" in r["roles"] and any(z.lower() in ("outside", "untrust", "internet") for z in r["src_zones"]) \
                and any(m.lower() == "any" for m in r["src"]) and str(r.get("action", "")).lower() == "allow":
            add("medium", f"防火牆規則 {r['rule_id']}「{r.get('name')}」允許任意外部來源連入", ", ".join(r["ports"]), "防火牆")

    if ent.capped:
        add("info", "延伸範圍已達上限", f"IP 上限 {MAX_IPS}、主機上限 {MAX_HOSTS}，部分關聯未展開。", "概況")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    F.sort(key=lambda f: order.get(f["severity"], 9))
    return F


# ---------------------------------------------------------------- 網段

def subnet_view(db: Db, cidr: str) -> dict:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen < 16:
        raise ValueError("網段太大，請用 /16 以下")
    prefix = ".".join(str(net.network_address).split(".")[: (2 if net.prefixlen < 24 else 3)]) + "."
    found = defaultdict(lambda: {"hosts": set(), "macs": set(), "purpose": set(), "sources": set()})
    for spec in SOURCES:
        ip_cols = _src_ip_cols(db, spec)
        if not ip_cols:
            continue
        conds = " OR ".join(f"{q_ident(c)} LIKE ?" for c in ip_cols)
        rows = db.q(f"SELECT TOP 2000 * FROM {spec['table']} WHERE {conds}", [contains(prefix)] * len(ip_cols), db=spec["db"])
        for r in rows:
            for c in ip_cols:
                for ip in ips_in(r.get(c)):
                    if ipaddress.IPv4Address(ip) in net:
                        f = found[ip]
                        f["sources"].add(spec["label"])
                        for hc in spec.get("host_cols") or []:
                            h = clean_host(r.get(hc))
                            if h:
                                f["hosts"].add(h)
                        for mc in spec.get("mac_cols") or []:
                            m = norm_mac(r.get(mc))
                            if m:
                                f["macs"].add(m)
                        for pc in ("設備", "Unnamed_8", "device_purpose", "Area_or_Purpose", "區域_用途"):
                            if r.get(pc):
                                f["purpose"].add(str(r[pc])[:50])
    items = [{"ip": ip, "hosts": sorted(v["hosts"]), "macs": sorted(v["macs"]), "purpose": sorted(v["purpose"])[:2],
              "sources": sorted(v["sources"])} for ip, v in found.items()]
    items.sort(key=lambda x: ipaddress.IPv4Address(x["ip"]))
    return {"cidr": str(net), "size": net.num_addresses, "items": items}


# ---------------------------------------------------------------- 入口

def classify(q: str) -> str:
    s = q.strip()
    if CIDR_RE.fullmatch(s):
        return "cidr"
    if IP_RE.fullmatch(s) and ips_in(s):
        return "ip"
    if TICKET_RE.fullmatch(s):
        return "ticket"
    if re.fullmatch(r"[0-9A-Fa-f]{2}([:\-][0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}(\.[0-9A-Fa-f]{4}){2}|[0-9A-Fa-f]{12}", s):
        return "mac"
    return "keyword"


def search(q: str, pick_host: str | None = None) -> dict:
    t0 = time.time()
    q = validate_query(q)
    if pick_host is not None:
        pick_host = validate_query(pick_host, field="主機名稱", max_len=100)
    kind = classify(q)
    if kind == "keyword" and len(q) < MIN_KEYWORD_LEN:
        raise ValueError(f"關鍵字至少要 {MIN_KEYWORD_LEN} 個字")
    db = Db()
    try:
        res = {"query": q, "kind": kind}
        ticket = None
        if kind == "cidr":
            res["subnet"] = subnet_view(db, q)
            res["elapsed"] = round(time.time() - t0, 2)
            return res
        if kind == "ip":
            ent = Entity(); ent.add_ip(q, "輸入")
        elif kind == "mac":
            ent = Entity(); ent.macs.add(norm_mac(q)); ent.trace.append(f"MAC {norm_mac(q)} ← 輸入")
        elif kind == "ticket":
            ent, ticket = seed_ticket(db, q.upper())
            res["ticket"] = ticket
        else:
            if pick_host:
                ent = Entity(); ent.add_host(pick_host, "候選清單選擇")
            else:
                ent, cands = seed_keyword(db, q)
                res["candidates"] = cands
                if ent is None:
                    res["elapsed"] = round(time.time() - t0, 2)
                    return res

        src = resolve(db, ent)
        pub_cols = public_cols(db)
        cmdb = cmdb_section(db, ent, src)
        chat = chat_section(db, ent)
        fw = firewall_section(db, ent)
        soc = soc_section(db, ent, cmdb["ci_ids"])
        paths = network_paths(src.get("public", []), pub_cols)
        compare = compare_table(src, src.get("public", []), pub_cols)

        profile = {
            "hostnames": sorted(ent.hosts),
            "ips": sorted(ent.ips, key=lambda x: ipaddress.IPv4Address(x)),
            "macs": sorted(ent.macs),
            "related_ips": sorted(ent.related_ips - ent.ips, key=lambda x: ipaddress.IPv4Address(x)),
            "other_ips": sorted(ent.other_ips - ent.ips, key=lambda x: ipaddress.IPv4Address(x)),
            "purpose": pick(src, [("config", "設備"), ("syscat", "device_purpose"), ("endpoint", "Unnamed_2"),
                                  ("scan", "區域_用途"), ("ci_inv", "Area_or_Purpose")]) or
                       (paths[0]["purpose"] if paths else None),
            "os": pick(src, [("pc_asset", "os"), ("config", "OS"), ("dns", "運行作業系統_版本"), ("chat_server", "OSType")]),
            "zone": pick(src, [("config", "網路區域"), ("syscat", "network_zone"), ("scan", "區域_用途")]),
            "virtual": pick(src, [("config", "實_虛")]) or ("虛擬機" if any("vm" in str(r.get("CI_Class", "")).lower() for r in src.get("ci_inv", [])) else None),
            "site": pick(src, [("pc_asset", "site"), ("arp", "site"), ("dns", "設備位置"), ("config", "Unnamed_0")]),
            "vlan": pick(src, [("config", "vLAN_管理")]),
            "system_category": pick(src, [("syscat", "system_category_raw")]),
            "tisac": pick(src, [("syscat", "tisac_f202_code_raw")]),
            "custodian": pick(src, [("dns", "設備保管人"), ("pc_asset", "owner")]),
            "vendor": pick(src, [("dns", "維護廠商")]),
            "fqdn": pick(src, [("dns", "tcloud_freeway_gov_tw")]),
            "switch": pick(src, [("arp", "switch_name")]),
            "last_seen": pick(src, [("pc_asset", "report_time"), ("arp", "last_online_time")]),
            "public_facing": any(p["status"] and "服務" in p["status"] for p in paths),
            "registered": any(src.get(k) for k in ("config", "dns", "public", "pc_asset", "syscat", "endpoint", "netdev")),
        }
        res.update({
            "profile": profile,
            "trace": ent.trace,
            "paths": paths,
            "compare": compare,
            "sources": [{"key": s["key"], "label": s["label"], "rows": src.get(s["key"], [])} for s in SOURCES],
            "cmdb": cmdb,
            "chatcmdb": chat,
            "firewall": fw,
            "soc": soc,
        })
        res["findings"] = findings(ent, src, cmdb, chat, fw, soc, paths, compare, db)
        res["elapsed"] = round(time.time() - t0, 2)
        return res
    finally:
        db.close()


# ---------------------------------------------------------------- 全文掃描

def _text_tables(db: Db, dbname: str):
    def load():
        rows = db.q("""select s.name sch, t.name tbl, c.name col from sys.columns c
                       join sys.tables t on t.object_id=c.object_id join sys.schemas s on s.schema_id=t.schema_id
                       join sys.types ty on ty.user_type_id=c.user_type_id
                       where ty.name in ('nvarchar','varchar','nchar','char') and t.name <> 'sysdiagrams'
                       order by s.name, t.name, c.column_id""", db=dbname)
        tables = defaultdict(list)
        for r in rows:
            tables[(r["sch"], r["tbl"])].append(r["col"])
        return dict(tables)
    return cached(f"text_tables:{dbname}", load)


def deep_scan(q: str, limit_per_table: int = 30) -> dict:
    """掃兩個資料庫所有表的所有文字欄位（每表一次查詢）。"""
    t0 = time.time()
    q = validate_query(q)
    if len(q) < 3:
        raise ValueError("全文掃描至少要 3 個字")
    is_ip = classify(q) == "ip"
    db = Db()
    hits = []
    try:
        for dbname in (TCCMDB, CHATCMDB):
            if db.conns.get(dbname) is None:
                continue
            for (sch, tbl), cols in _text_tables(db, dbname).items():
                for i in range(0, len(cols), 500):
                    chunk = cols[i:i + 500]
                    where = " OR ".join(f"{q_ident(c)} LIKE ?" for c in chunk)
                    try:
                        rows = db.q(f"SELECT TOP {limit_per_table * 3} * FROM {q_ident(sch)}.{q_ident(tbl)} WHERE {where}",
                                    [contains(q)] * len(chunk), db=dbname)
                    except pyodbc.Error:
                        continue
                    kept, hit_cols = [], Counter()
                    for r in rows:
                        cs = [c for c in chunk if r.get(c) not in (None, "") and
                              (ip_match(r.get(c), q) if is_ip else q.lower() in str(r.get(c)).lower())]
                        if cs:
                            hit_cols.update(cs)
                            kept.append({"hit_cols": cs, "row": {k: v for k, v in r.items()
                                                                 if v not in (None, "") and k != "_imported_at"}})
                    if kept:
                        hits.append({"db": dbname, "table": f"{sch}.{tbl}", "hit_cols": dict(hit_cols),
                                     "count": len(kept), "rows": kept[:limit_per_table]})
        return {"query": q, "tables": hits, "elapsed": round(time.time() - t0, 2)}
    finally:
        db.close()
