"""把「高公局雲端案-配置表_202604.xlsx」對應載入 ChatCMDB（類別繼承式 CMDB）。

對應（依 ChatCMDB 既有慣例）：
  每台主機 = 1 筆 CMDB.CI（IDENTITY 取回 CIID）→ 依類別寫子表 → 記 1 筆 CMDB.CIDataSource。
    全區 實體機 → CIClass 3 (SERVER) + CMDB.Server + ASSET.Asset（有 IDRAC 判 Dell）
    全區 虛擬機 → CIClass 4 (VM)     + CMDB.VirtualMachine
    全區網路設備 → CIClass 5 (NETWORK) + CMDB.NetworkDevice（Cisco）
    內網DNS      → CIClass 3 (SERVER) + CMDB.Server（與全區去重）
  以 DataSource='CONFIG_XLSX' 標記本批；ExternalID=標準化主機名 → 可重跑不重複。

用法：
  python src/load_chatcmdb.py            # dry-run：只計算與列出樣本，不寫入（預設）
  python src/load_chatcmdb.py --apply    # 實際寫入 ChatCMDB
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
from pathlib import Path

import pandas as pd
import pyodbc

from hostmatch import norm_host, ips_of

ROOT = Path(__file__).resolve().parent.parent
XLSX = ROOT / "高公局雲端案-配置表_202604.xlsx"
CHAT_DB = "ChatCMDB"
SOURCE_CODE = "CONFIG_XLSX"

CLASS_SERVER, CLASS_VM, CLASS_NETWORK = 3, 4, 5
VENDOR_DELL, VENDOR_CISCO = 1, 5


def get_conn():
    conf = json.loads((ROOT / "db_conf.json").read_text(encoding="utf-8"))
    cs = (f"DRIVER={{{conf.get('driver','ODBC Driver 17 for SQL Server')}}};"
          f"SERVER={conf['server']};DATABASE={CHAT_DB};"
          f"UID={conf['username']};PWD={conf['password']};"
          f"Encrypt=no;TrustServerCertificate=yes")
    return pyodbc.connect(cs, autocommit=False)


def s(v) -> str:
    v = str(v).strip()
    return "" if v.lower() in ("nan", "nat", "none", "-") else v


def first_line(v) -> str:
    return s(v).splitlines()[0].strip() if s(v) else ""


def parse_os(v):
    """OS 字串 → (OSType, OSVersion)。"""
    t = s(v)
    if not t:
        return None, None
    if re.fullmatch(r"\d{1,4}", t):     # 純數字絕非 OS（多為誤填的 vLAN 編號）
        return None, None
    low = t.lower()
    table = [
        ("vmware esxi", "VMware ESXi"), ("esxi", "VMware ESXi"),
        ("windows server", "Windows Server"), ("windows storage", "Windows Storage Server"),
        ("windows", "Windows"), ("rhel", "RHEL"), ("red hat", "RHEL"),
        ("centos", "CentOS"), ("ubuntu", "Ubuntu"), ("linux", "Linux"),
        ("santricity", "SANtricity"), ("vmware", "VMware"),
    ]
    for key, ostype in table:
        if key in low:
            rest = re.sub(re.escape(key), "", t, flags=re.I).lstrip(" ,._").strip()
            return ostype, (rest[:100] or None)
    return t[:50], None


def parse_cpu_count(v):
    t = s(v)
    m = re.search(r"=\s*(\d+)\s*(?:v?cpus?|logical)", t, re.I)
    if m:
        return int(m.group(1))
    m = re.search(r"(\d+)\s*v?cpus?\b", t, re.I)
    return int(m.group(1)) if m else None


def parse_mem_gb(v):
    m = re.search(r"(\d+(?:\.\d+)?)\s*(TB|GB)", s(v), re.I)
    if not m:
        return None
    val = float(m.group(1))
    return int(val * 1024) if m.group(2).upper() == "TB" else int(val)


def col(df, *keys):
    for c in df.columns:
        if any(k in str(c) for k in keys):
            return c
    return None


# ---------------- 逐表建構「計畫」（不寫 DB） ----------------
def build_plan():
    xls = pd.ExcelFile(XLSX)
    plan = []          # 每筆 = dict(kind, ci, sub, asset, external_id, src_sheet)
    seen = set()       # 本批去重（normalized hostname）

    def add(kind, ci, sub, asset, ext, sheet):
        if not ext or ext in seen:
            return "dup"
        seen.add(ext)
        plan.append({"kind": kind, "ci": ci, "sub": sub,
                     "asset": asset, "external_id": ext, "sheet": sheet})
        return "ok"

    # ---- 全區 ----
    z = pd.read_excel(xls, "全區", dtype=str)
    c_host = col(z, "主機名稱"); c_pv = col(z, "實/虛"); c_os = col(z, "OS")
    c_ip = col(z, "管理-IP"); c_idrac = col(z, "IDRAC"); c_dev = col(z, "設備")
    c_area = col(z, "網路區域"); c_cpu = col(z, "CPU"); c_mem = col(z, "記憶體")
    c_mac = col(z, "MAC"); c_vlan = col(z, "vLAN")
    skip_noname = 0
    for _, r in z.iterrows():
        host = s(r[c_host])
        if not host:
            skip_noname += 1
            continue
        ext = norm_host(host)
        pv = s(r[c_pv])
        # 來源資料現實：台南(10.145)/坪林(10.119)整區「欄位左移一格」——
        # 「OS」欄放的其實是 vLAN 編號、「vLAN(管理)」欄放的才是管理 IP。
        # 偵測：OS 欄為純數字(vLAN) → 視為位移列，IP 改讀 vLAN 欄、OS 無值。
        os_raw = s(r[c_os]) if c_os else ""
        shifted = bool(re.fullmatch(r"\d{3,4}", os_raw))
        if shifted:
            ipsrc = r[c_vlan] if c_vlan else ""
            ip = ips_of(ipsrc)[0] if ips_of(ipsrc) else None
            ostype, osver = None, None
        else:
            ip = ips_of(r[c_ip])[0] if c_ip and ips_of(r[c_ip]) else None
            ostype, osver = parse_os(r[c_os]) if c_os else (None, None)
        area = s(r[c_area]) if c_area else ""
        env = "DMZ" if "DMZ" in area else "Production"
        base_ci = {"CIName": host, "Environment": env, "LifecycleStatus": "Active",
                   "Criticality": "Medium", "OwnerOrganizationID": 1,
                   "Description": (first_line(r[c_dev]) if c_dev else None)}
        if pv == "虛擬機":
            ci = {**base_ci, "CIClassID": CLASS_VM}
            sub = ("VirtualMachine", {"VMName": host[:255], "HypervisorType": "VMware",
                    "CPUCount": parse_cpu_count(r[c_cpu]) if c_cpu else None,
                    "MemoryGB": parse_mem_gb(r[c_mem]) if c_mem else None,
                    "IPAddress": ip, "OSType": ostype, "OSVersion": osver,
                    "PowerState": "PoweredOn"})
            add("VM", ci, sub, None, ext, "全區")
        else:
            # 實體機（或具名的非 VM）→ Server；實體機另建 Asset
            ci = {**base_ci, "CIClassID": CLASS_SERVER}
            sub = ("Server", {"Hostname": host[:255], "IPAddress": ip,
                    "OSType": ostype, "OSVersion": osver,
                    "CPUCount": parse_cpu_count(r[c_cpu]) if c_cpu else None,
                    "CPUModel": (first_line(r[c_cpu])[:200] if c_cpu else None),
                    "MemoryGB": parse_mem_gb(r[c_mem]) if c_mem else None,
                    "PhysicalVirtual": "Physical" if pv == "實體機" else None})
            asset = None
            if pv == "實體機":
                has_idrac = bool(c_idrac and ips_of(r[c_idrac]))
                asset = {"AssetTag": f"XLSX-{ext}"[:50], "AssetName": host[:200],
                         "AssetType": "Server",
                         "VendorID": VENDOR_DELL if has_idrac else None,
                         "SerialNumber": None, "ModelNumber": None,
                         "LifecycleStatus": "In Use", "LocationID": 1, "OrganizationID": 1}
            add("Server", ci, sub, asset, ext, "全區")

    # ---- 全區網路設備（多數無主機名，用 設備+IP 合成名） ----
    net = pd.read_excel(xls, "全區網路設備", dtype=str)
    n_host = col(net, "主機名稱"); n_dev = col(net, "設備")
    n_ip = col(net, "管理-IP"); n_loc = col(net, "位置")
    skip_net = 0
    for _, r in net.iterrows():
        host = s(r[n_host]) if n_host else ""
        dev = first_line(r[n_dev]) if n_dev else ""
        ip = ips_of(r[n_ip])[0] if n_ip and ips_of(r[n_ip]) else None
        if not host and not ip:
            skip_net += 1
            continue
        name = host or f"{dev or 'NETDEV'}-{ip}"
        ext = norm_host(host) if host else f"net-{ip}"
        vendor = VENDOR_CISCO if "cisco" in (dev or "").lower() else None
        ci = {"CIName": name[:200], "CIClassID": CLASS_NETWORK, "Environment": "Production",
              "LifecycleStatus": "Active", "Criticality": "Medium",
              "OwnerOrganizationID": 1, "Description": dev[:1000] if dev else None}
        sub = ("NetworkDevice", {"DeviceType": "Switch" if "cisco" in (dev or "").lower() else "Network",
                "ManagementIP": ip, "Hostname": (host or None), "ModelNumber": (dev[:200] or None)})
        # NetworkDevice 沒有 VendorID 欄，供應商記在 Asset？此處不建 Asset，供應商略
        add("Net", ci, sub, None, ext, "全區網路設備")

    # ---- 內網DNS（與全區去重） ----
    dns = pd.read_excel(xls, "內網DNS服務需求表", dtype=str)
    d_host = col(dns, "主機名稱"); d_ip = col(dns, "IP位址"); d_os = col(dns, "作業系統", "運行作業")
    for _, r in dns.iterrows():
        host = s(r[d_host]) if d_host else ""
        if not host:
            continue
        ext = norm_host(host)
        ip = ips_of(r[d_ip])[0] if d_ip and ips_of(r[d_ip]) else None
        ostype, osver = parse_os(r[d_os]) if d_os else (None, None)
        ci = {"CIName": host, "CIClassID": CLASS_SERVER, "Environment": "Production",
              "LifecycleStatus": "Active", "Criticality": "Medium",
              "OwnerOrganizationID": 1, "Description": "內網DNS服務需求表"}
        sub = ("Server", {"Hostname": host[:255], "IPAddress": ip,
                "OSType": ostype, "OSVersion": osver, "PhysicalVirtual": None})
        add("DNS-Server", ci, sub, None, ext, "內網DNS")

    return plan, {"全區_無主機名略過": skip_noname, "網路設備_無IP無名略過": skip_net}


def get_loaded_external_ids(cur, ds_id):
    if ds_id is None:
        return set()
    cur.execute("SELECT ExternalID FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)
    return {row[0] for row in cur.fetchall() if row[0]}


def ensure_datasource(cur, apply):
    cur.execute("SELECT DataSourceID FROM CMDB.DataSource WHERE SourceCode=?", SOURCE_CODE)
    row = cur.fetchone()
    if row:
        return row[0]
    if not apply:
        return None
    cur.execute(
        "INSERT INTO CMDB.DataSource (SourceCode, SourceName, SourceType, Priority, Status, CreatedAt) "
        "OUTPUT INSERTED.DataSourceID VALUES (?,?,?,?,?,SYSUTCDATETIME())",
        SOURCE_CODE, "高公局配置表 Excel", "FILE", 5, "Active")
    return cur.fetchone()[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="實際寫入（預設 dry-run）")
    args = ap.parse_args()
    apply = args.apply

    plan, skips = build_plan()
    from collections import Counter
    kinds = Counter(p["kind"] for p in plan)

    cn = get_conn(); cur = cn.cursor()
    ds_id = ensure_datasource(cur, apply)
    already = get_loaded_external_ids(cur, ds_id)
    todo = [p for p in plan if p["external_id"] not in already]

    print(f"=== {'APPLY' if apply else 'DRY-RUN'}  來源:{XLSX.name} ===")
    print(f"計畫 CI 數：{len(plan)}（{dict(kinds)}）")
    print(f"略過：{skips}")
    print(f"DataSource '{SOURCE_CODE}' 既有 ExternalID：{len(already)}；本次待寫入：{len(todo)}")
    print("\n--- 樣本（前 8）---")
    for p in todo[:8]:
        sub_t, sub_d = p["sub"]
        ip = sub_d.get("IPAddress") or sub_d.get("ManagementIP")
        print(f"  [{p['kind']:<10}] {p['ci']['CIName'][:34]:<34} class={p['ci']['CIClassID']} "
              f"IP={ip} OS={sub_d.get('OSType')} asset={'Y' if p['asset'] else '-'}")

    if not apply:
        print("\n(dry-run：未寫入任何資料。加 --apply 才會寫入。)")
        cn.rollback(); cn.close()
        return

    n_ci = n_asset = n_sub = 0
    for p in todo:
        asset_id = None
        if p["asset"]:
            cur.execute(
                "INSERT INTO ASSET.Asset (AssetTag,AssetName,AssetType,VendorID,SerialNumber,"
                "ModelNumber,LifecycleStatus,LocationID,OrganizationID,CreatedAt) "
                "OUTPUT INSERTED.AssetID VALUES (?,?,?,?,?,?,?,?,?,SYSUTCDATETIME())",
                p["asset"]["AssetTag"], p["asset"]["AssetName"], p["asset"]["AssetType"],
                p["asset"]["VendorID"], p["asset"]["SerialNumber"], p["asset"]["ModelNumber"],
                p["asset"]["LifecycleStatus"], p["asset"]["LocationID"], p["asset"]["OrganizationID"])
            asset_id = cur.fetchone()[0]; n_asset += 1
        ci = dict(p["ci"])
        if asset_id:
            ci["AssetID"] = asset_id
        cols = [k for k, v in ci.items() if v is not None]
        cur.execute(
            f"INSERT INTO CMDB.CI ({','.join(cols)},CreatedAt) "
            f"OUTPUT INSERTED.CIID VALUES ({','.join('?' for _ in cols)},SYSUTCDATETIME())",
            *[ci[c] for c in cols])
        ci_id = cur.fetchone()[0]; n_ci += 1
        sub_t, sub_d = p["sub"]
        sub_d = {"CIID": ci_id, **{k: v for k, v in sub_d.items() if v is not None}}
        scols = list(sub_d.keys())
        cur.execute(
            f"INSERT INTO CMDB.{sub_t} ({','.join(scols)},CreatedAt) "
            f"VALUES ({','.join('?' for _ in scols)},SYSUTCDATETIME())",
            *[sub_d[c] for c in scols])
        n_sub += 1
        cur.execute(
            "INSERT INTO CMDB.CIDataSource (CIID,DataSourceID,ExternalID,FirstSeenAt,LastSeenAt,"
            "ConfidenceScore,IsPrimarySource,CreatedAt) "
            "VALUES (?,?,?,SYSUTCDATETIME(),SYSUTCDATETIME(),?,?,SYSUTCDATETIME())",
            ci_id, ds_id, p["external_id"], 90, 1)
    cn.commit()
    print(f"\n完成寫入：CI={n_ci}, 子表={n_sub}, Asset={n_asset}（DataSource={SOURCE_CODE}）")
    cn.close()


if __name__ == "__main__":
    main()
