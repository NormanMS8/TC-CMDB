"""把「電腦資產(YYYYMMDD).xlsx」（神網端點盤點）載入 ChatCMDB。

每一台電腦（筆電/桌機/端點）=
  CMDB.CI（CIClass = Workstation，新增類別，取回 CIID）
    + CMDB.Server 子表（Hostname/IP/OS/CPU/記憶體 等技術規格，沿用既有子表）
    + ASSET.Asset（資產視角：保管人/部門/序號/型號/廠牌/財產編號）
    + CMDB.CIDataSource（DataSource='PCASSET_XLSX'，ExternalID=標準化電腦名稱）

以 ExternalID 去重 → 可重跑不重複（已載入者略過）。

用法：
  python src/load_pcasset_chatcmdb.py                 # dry-run：只計算與列出樣本（預設）
  python src/load_pcasset_chatcmdb.py --apply         # 實際寫入 ChatCMDB
  python src/load_pcasset_chatcmdb.py --file "電腦資產(20260910).xlsx"
"""
from __future__ import annotations

import argparse
import re
from collections import Counter
from pathlib import Path

import pandas as pd

from hostmatch import norm_host, ips_of
from chatcmdb_common import get_conn, s, purge_datasource

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_XLSX = ROOT / "電腦資產(20260910).xlsx"
SOURCE_CODE = "PCASSET_XLSX"

# 端點廠牌字串 → 既有 ASSET.Vendor 名稱（其餘 get-or-create）
KNOWN_VENDORS = {
    "dell": "Dell Technologies", "vmware": "VMware", "microsoft": "Microsoft",
    "red hat": "Red Hat", "redhat": "Red Hat", "cisco": "Cisco",
}

ASSET_TYPE_MAP = {
    "筆記型電腦": "Laptop", "筆電": "Laptop",
    "桌上型電腦": "Desktop", "桌機": "Desktop",
    "伺服器": "Server", "平板": "Tablet", "工作站": "Workstation",
}

CLASS_SERVER = 3  # 既有 CMDB.CIClass：Server（Workstation 為本腳本新增，ID 寫入時取回）

# Linux 伺服器常見發行版關鍵字（此端點清單其實混有不少伺服器）
_SERVER_OS_HINTS = ("server", "rhel", "red hat", "centos", "ubuntu", "linux", "esxi", "santricity")
_WS_TYPE_HINTS = ("筆記", "筆電", "桌上", "桌機", "平板", "tablet", "laptop", "desktop")


def classify_kind(pctype: str, os_name: str) -> str:
    """判斷這列是伺服器還是端點工作站。
    端點類型明示(筆電/桌機/平板) → Workstation；
    否則 OS 含 server/Linux 發行版 → Server；其餘(Win10/11 用戶端) → Workstation。
    """
    t = (pctype or "").lower()
    if any(h in t for h in _WS_TYPE_HINTS):
        return "Workstation"
    o = (os_name or "").lower()
    if any(h in o for h in _SERVER_OS_HINTS):
        return "Server"
    return "Workstation"


def first_line(v) -> str:
    return s(v).splitlines()[0].strip() if s(v) else ""


def to_int(v):
    m = re.search(r"\d+", s(v))
    return int(m.group(0)) if m else None


def parse_mem_gb(v):
    """'8GB (8417718272)' / '16 GB' → 16。"""
    m = re.search(r"(\d+(?:\.\d+)?)\s*(TB|GB|MB)", s(v), re.I)
    if not m:
        return None
    val = float(m.group(1)); unit = m.group(2).upper()
    if unit == "TB":
        return int(val * 1024)
    if unit == "MB":
        return int(val / 1024) or 1
    return int(val)


def clean_mac(v) -> str:
    """'FC:34:97:00:47:AE;' → 'FC:34:97:00:47:AE'（取第一個，去尾分號）。"""
    t = s(v).replace(";", " ")
    m = re.search(r"[0-9A-Fa-f]{2}(?:[:\-][0-9A-Fa-f]{2}){5}", t)
    return m.group(0).upper().replace("-", ":") if m else ""


def col(df, *keys):
    for c in df.columns:
        if any(k in str(c) for k in keys):
            return c
    return None


def vendor_code(name: str) -> str:
    code = re.sub(r"[^0-9A-Za-z]", "", name.split()[0].upper()) if name.split() else ""
    return (code or "VENDOR")[:20]


def asset_type_of(v) -> str:
    t = s(v)
    for k, val in ASSET_TYPE_MAP.items():
        if k in t:
            return val
    return "Workstation"


# ---------------- 逐列建構「計畫」（不寫 DB） ----------------
def build_plan(xlsx: Path):
    df = pd.read_excel(xlsx, sheet_name=0, dtype=str)
    c = {
        "host": col(df, "電腦名稱"), "dept": col(df, "完整部門", "部門名稱"),
        "login": col(df, "登入者"), "keeper": col(df, "保管人"),
        "ip": col(df, "IP位址"), "extip": col(df, "外部網路IP"),
        "mac": col(df, "MAC"), "domain": col(df, "網域"),
        "os": col(df, "作業系統"), "osver": col(df, "作業系統版本"),
        "osdesc": col(df, "作業系統描述"),
        "mb": col(df, "主機板"), "mbvendor": col(df, "主機板製造商"),
        "mbserial": col(df, "主機板序號"), "mbbrand": col(df, "主機板品牌名稱"),
        "uuid": col(df, "主機板UUID"),
        "cpu": col(df, "CPU"), "cores": col(df, "CPU核心數"),
        "mem": col(df, "記憶體"), "disk": col(df, "磁碟容量"),
        "prop": col(df, "財產編號"), "chassis": col(df, "機殼序號"),
        "loc": col(df, "放置地點"), "pctype": col(df, "電腦類型"),
        "online": col(df, "連線狀態"), "report": col(df, "資產回報時間"),
        "agent": col(df, "神網Client版本"),
    }

    plan, seen, skip_noname, vendors_needed = [], set(), 0, {}
    for _, r in df.iterrows():
        def g(key):
            cc = c.get(key)
            return s(r[cc]) if cc else ""

        host = g("host")
        if not host:
            skip_noname += 1
            continue
        ext = norm_host(host)
        if not ext or ext in seen:
            continue
        seen.add(ext)

        ip = ips_of(g("ip"))[0] if ips_of(g("ip")) else None
        mac = clean_mac(g("mac"))
        domain = g("domain")
        os_name = first_line(g("os"))
        os_ver = g("osver")
        keeper = g("keeper")
        login = g("login")
        owner = keeper or (login.split("\\")[-1] if "\\" in login else login)

        # 廠牌 get-or-create
        mbvendor = first_line(g("mbvendor"))
        vname = None
        if mbvendor:
            low = mbvendor.lower()
            vname = next((v for k, v in KNOWN_VENDORS.items() if k in low), mbvendor[:200])
            vendors_needed.setdefault(vname, vendor_code(vname))

        notes_parts = []
        if mac:
            notes_parts.append(f"MAC={mac}")
        if domain:
            notes_parts.append(f"Domain={domain}")
        if g("disk"):
            notes_parts.append(f"Disk={g('disk')}")
        if g("online"):
            notes_parts.append(f"連線={g('online')}")
        if g("agent"):
            notes_parts.append(f"神網={g('agent')}")
        if g("loc"):
            notes_parts.append(f"位置={g('loc')}")
        if g("report"):
            notes_parts.append(f"回報={g('report')}")
        notes = "; ".join(notes_parts)[:1000] or None

        kind = classify_kind(g("pctype"), os_name)   # "Server" | "Workstation"
        asset_type = "Server" if kind == "Server" else asset_type_of(g("pctype"))
        ci = {"CIName": host[:200], "CIClassID": None,  # class 於寫入時依 kind 補
              "Environment": "Production", "LifecycleStatus": "Active",
              "Criticality": "Medium" if kind == "Server" else "Low",
              "OwnerOrganizationID": 1,
              "Description": (g("osdesc") or g("dept"))[:1000] or None}
        server = {"Hostname": host[:255],
                  "FQDN": (f"{host}.{domain}"[:500] if domain else None),
                  "IPAddress": ip,
                  "OSType": (os_name[:50] or None),
                  "OSVersion": (os_ver[:100] or None),
                  "CPUCount": to_int(g("cores")),
                  "CPUModel": (first_line(g("cpu"))[:200] or None),
                  "MemoryGB": parse_mem_gb(g("mem")),
                  "PhysicalVirtual": "Physical",
                  "SerialNumber": (g("chassis") or g("mbserial") or g("uuid"))[:200] or None}
        asset = {"AssetTag": (g("prop") or f"PCA-{ext}")[:50],
                 "AssetName": host[:200],
                 "AssetType": asset_type,
                 "VendorName": vname,
                 "SerialNumber": (g("chassis") or g("mbserial"))[:200] or None,
                 "ModelNumber": (first_line(g("mbbrand")) or first_line(g("mb")))[:200] or None,
                 "LifecycleStatus": "In Use", "LocationID": None, "OrganizationID": 1,
                 "OwnerName": owner[:100] or None,
                 "Department": (g("dept"))[:100] or None,
                 "Notes": notes}
        plan.append({"kind": kind, "ci": ci, "server": server,
                     "asset": asset, "external_id": ext})

    return plan, {"無電腦名稱略過": skip_noname}, vendors_needed


def ensure_class(cur, apply) -> int | None:
    cur.execute("SELECT CIClassID FROM CMDB.CIClass WHERE ClassCode=?", "WORKSTATION")
    row = cur.fetchone()
    if row:
        return row[0]
    if not apply:
        return None
    cur.execute(
        "INSERT INTO CMDB.CIClass (ParentCIClassID,ClassCode,ClassName,Description,"
        "IsAbstract,Status,CreatedAt) OUTPUT INSERTED.CIClassID "
        "VALUES (?,?,?,?,?,?,SYSUTCDATETIME())",
        1, "WORKSTATION", "Workstation", "端點電腦（筆電/桌機）", 0, "Active")
    return cur.fetchone()[0]


def ensure_datasource(cur, apply) -> int | None:
    cur.execute("SELECT DataSourceID FROM CMDB.DataSource WHERE SourceCode=?", SOURCE_CODE)
    row = cur.fetchone()
    if row:
        return row[0]
    if not apply:
        return None
    cur.execute(
        "INSERT INTO CMDB.DataSource (SourceCode,SourceName,SourceType,Priority,Status,CreatedAt) "
        "OUTPUT INSERTED.DataSourceID VALUES (?,?,?,?,?,SYSUTCDATETIME())",
        SOURCE_CODE, "神網電腦資產 Excel", "FILE", 6, "Active")
    return cur.fetchone()[0]


def resolve_vendor_ids(cur, vendors_needed: dict, apply) -> dict:
    """vendor 名稱 → VendorID（沿用既有，否則 get-or-create）。"""
    out = {}
    for vname, vcode in vendors_needed.items():
        cur.execute("SELECT VendorID FROM ASSET.Vendor WHERE VendorName=? OR VendorCode=?",
                    vname, vcode)
        row = cur.fetchone()
        if row:
            out[vname] = row[0]
        elif apply:
            # VendorCode 需唯一，衝突時加尾碼
            code = vcode
            cur.execute("SELECT 1 FROM ASSET.Vendor WHERE VendorCode=?", code)
            if cur.fetchone():
                code = (vcode[:16] + str(abs(hash(vname)) % 1000))[:20]
            cur.execute(
                "INSERT INTO ASSET.Vendor (VendorCode,VendorName,Status,CreatedAt) "
                "OUTPUT INSERTED.VendorID VALUES (?,?,?,SYSUTCDATETIME())",
                code, vname[:200], "Active")
            out[vname] = cur.fetchone()[0]
        else:
            out[vname] = None
    return out


def get_loaded_external_ids(cur, ds_id):
    if ds_id is None:
        return set()
    cur.execute("SELECT ExternalID FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)
    return {row[0] for row in cur.fetchall() if row[0]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    ap.add_argument("--reset", action="store_true",
                    help="先清掉本 DataSource 既有資料再重灌（需搭配 --apply）")
    ap.add_argument("--file", help="來源 xlsx（預設 電腦資產(20260910).xlsx）")
    args = ap.parse_args()
    apply = args.apply
    xlsx = Path(args.file) if args.file else DEFAULT_XLSX
    if not xlsx.is_absolute():
        xlsx = ROOT / xlsx
    if not xlsx.exists():
        raise SystemExit(f"找不到檔案：{xlsx}")

    plan, skips, vendors_needed = build_plan(xlsx)
    kinds = Counter(p["kind"] for p in plan)
    types = Counter(p["asset"]["AssetType"] for p in plan)

    cn = get_conn(); cur = cn.cursor()
    class_id = ensure_class(cur, apply)
    ds_id = ensure_datasource(cur, apply)
    if args.reset and apply and ds_id is not None:
        st = purge_datasource(cur, ds_id)
        cn.commit()
        print(f"[reset] 已清空 DataSource '{SOURCE_CODE}'：{st}")
    vendor_ids = resolve_vendor_ids(cur, vendors_needed, apply)
    already = get_loaded_external_ids(cur, ds_id)
    todo = [p for p in plan if p["external_id"] not in already]

    print(f"=== {'APPLY' if apply else 'DRY-RUN'}  來源:{xlsx.name} ===")
    print(f"計畫 CI（電腦）數：{len(plan)}（類別 {dict(kinds)}；資產型別 {dict(types)}）")
    print(f"略過：{skips}")
    print(f"需用廠牌：{list(vendors_needed)}")
    print(f"Workstation CIClassID={class_id}；DataSource '{SOURCE_CODE}' ID={ds_id}")
    print(f"既有 ExternalID：{len(already)}；本次待寫入：{len(todo)}")
    print("\n--- 樣本（前 8）---")
    for p in todo[:8]:
        sv = p["server"]; a = p["asset"]
        print(f"  [{p['kind'][:2]}] {p['ci']['CIName'][:18]:<18} {a['AssetType']:<10} IP={sv['IPAddress']} "
              f"OS={sv['OSType']} {sv['OSVersion']} CPU={sv['CPUCount']}c MEM={sv['MemoryGB']}GB "
              f"owner={a['OwnerName']}")

    if not apply:
        print("\n(dry-run：未寫入任何資料。加 --apply 才會寫入。)")
        cn.rollback(); cn.close()
        return

    n_ci = n_sub = n_asset = 0
    for p in todo:
        a = p["asset"]
        vid = vendor_ids.get(a["VendorName"]) if a["VendorName"] else None
        cur.execute(
            "INSERT INTO ASSET.Asset (AssetTag,AssetName,AssetType,VendorID,SerialNumber,"
            "ModelNumber,LifecycleStatus,LocationID,OrganizationID,OwnerName,Department,Notes,CreatedAt) "
            "OUTPUT INSERTED.AssetID VALUES (?,?,?,?,?,?,?,?,?,?,?,?,SYSUTCDATETIME())",
            a["AssetTag"], a["AssetName"], a["AssetType"], vid, a["SerialNumber"],
            a["ModelNumber"], a["LifecycleStatus"], a["LocationID"], a["OrganizationID"],
            a["OwnerName"], a["Department"], a["Notes"])
        asset_id = cur.fetchone()[0]; n_asset += 1

        ci = dict(p["ci"])
        ci["CIClassID"] = CLASS_SERVER if p["kind"] == "Server" else class_id
        ci["AssetID"] = asset_id
        cols = [k for k, v in ci.items() if v is not None]
        cur.execute(
            f"INSERT INTO CMDB.CI ({','.join(cols)},CreatedAt) "
            f"OUTPUT INSERTED.CIID VALUES ({','.join('?' for _ in cols)},SYSUTCDATETIME())",
            *[ci[k] for k in cols])
        ci_id = cur.fetchone()[0]; n_ci += 1

        sub = {"CIID": ci_id, **{k: v for k, v in p["server"].items() if v is not None}}
        scols = list(sub.keys())
        cur.execute(
            f"INSERT INTO CMDB.Server ({','.join(scols)},CreatedAt) "
            f"VALUES ({','.join('?' for _ in scols)},SYSUTCDATETIME())",
            *[sub[k] for k in scols])
        n_sub += 1

        cur.execute(
            "INSERT INTO CMDB.CIDataSource (CIID,DataSourceID,ExternalID,FirstSeenAt,LastSeenAt,"
            "ConfidenceScore,IsPrimarySource,CreatedAt) "
            "VALUES (?,?,?,SYSUTCDATETIME(),SYSUTCDATETIME(),?,?,SYSUTCDATETIME())",
            ci_id, ds_id, p["external_id"], 85, 1)

    cn.commit()
    print(f"\n完成寫入：CI={n_ci}, Server 子表={n_sub}, Asset={n_asset}（DataSource={SOURCE_CODE}）")
    cn.close()


if __name__ == "__main__":
    main()
