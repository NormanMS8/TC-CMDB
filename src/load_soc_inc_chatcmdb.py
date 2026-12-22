"""把 SOC 資安 INC（E:\\資安INC整理）載入 ChatCMDB（重、類別繼承式）— 方案 A。

在 ChatCMDB 另開正規化事件域 ITSM.SecurityTicket / ITSM.SecurityIncidentLog，
三個 CIID 皆 FK → CMDB.CI；比照 load_chatcmdb 的慣例：
  - 主機→CI：先以 CIDataSource.ExternalID / norm_host(CIName) 對回既有 CMDB.CI；
  - 對不到的『我方』主機（DISCOVERED）→ 補建 CMDB.CI(class=SERVER, 'Discovered')
    + CMDB.CIDataSource(SOURCE_CODE='SOC_INC')；
  - 外部/境外攻擊者（EXTERNAL）→ 不建 CI，日誌 CIID 留 NULL（只留 IP 字串）。
可重跑：先清空 ITSM.* 的 SOC 資料再重寫；已建的 DISCOVERED CI 以 ExternalID 去重不重複建。

用法：
  python src/load_soc_inc_chatcmdb.py            # dry-run
  python src/load_soc_inc_chatcmdb.py --apply    # 實際寫入 ChatCMDB
  python src/load_soc_inc_chatcmdb.py --apply --period 1150818-1150907
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pyodbc

from db import load_conf
from hostmatch import norm_host, classify_orphan
import soc_inc

CHAT_DB = "ChatCMDB"
SOURCE_CODE = "SOC_INC"
CLASS_SERVER = 3
ROOT = Path(__file__).resolve().parent.parent


def get_conn():
    conf = load_conf()
    cs = (f"DRIVER={{{conf['driver']}}};SERVER={conf['server']};DATABASE={CHAT_DB};"
          f"UID={conf['username']};PWD={conf['password']};Encrypt=no;TrustServerCertificate=yes")
    return pyodbc.connect(cs, autocommit=False)


def _s(v):
    """文字值 → str 或 None（去除 NaN/<NA>/空）。"""
    if v is None:
        return None
    s = str(v)
    return None if s in ("", "nan", "NaN", "<NA>", "NaT") else s


def _i(v):
    """整數值 → int 或 None。"""
    if v is None:
        return None
    try:
        if v != v:            # NaN
            return None
    except Exception:
        pass
    try:
        return int(v)
    except (ValueError, TypeError):
        return None


def ensure_ddl(cur):
    cur.execute("IF NOT EXISTS(SELECT 1 FROM sys.schemas WHERE name='ITSM') EXEC('CREATE SCHEMA [ITSM]')")
    cur.execute("""
IF OBJECT_ID('ITSM.SecurityTicket','U') IS NULL
CREATE TABLE ITSM.SecurityTicket(
  TicketID BIGINT IDENTITY(1,1) PRIMARY KEY, TicketNo VARCHAR(40) NOT NULL UNIQUE,
  Name NVARCHAR(400) NULL, Period VARCHAR(20) NULL, EventCount INT NULL,
  FirstTime VARCHAR(40) NULL, LastTime VARCHAR(40) NULL,
  AttackerIPs NVARCHAR(400) NULL, AttackerCountries NVARCHAR(200) NULL,
  TargetHosts NVARCHAR(1000) NULL, TargetIPs NVARCHAR(400) NULL,
  AffectedCIID BIGINT NULL, Status VARCHAR(40) NULL, FixResult NVARCHAR(1000) NULL,
  DocxPath NVARCHAR(500) NULL, CreatedAt DATETIME2 DEFAULT SYSUTCDATETIME(),
  CONSTRAINT FK_SecTicket_CI FOREIGN KEY(AffectedCIID) REFERENCES CMDB.CI(CIID))""")
    cur.execute("""
IF OBJECT_ID('ITSM.SecurityIncidentLog','U') IS NULL
CREATE TABLE ITSM.SecurityIncidentLog(
  LogID BIGINT IDENTITY(1,1) PRIMARY KEY, TicketNo VARCHAR(40) NOT NULL,
  Period VARCHAR(20) NULL, EventTime VARCHAR(40) NULL, Title NVARCHAR(400) NULL,
  Protocol VARCHAR(40) NULL,
  SourceName NVARCHAR(200) NULL, SourceIP VARCHAR(50) NULL, SourceCIID BIGINT NULL,
  TargetName NVARCHAR(200) NULL, TargetIP VARCHAR(50) NULL, TargetCIID BIGINT NULL,
  DeviceName NVARCHAR(200) NULL, DeviceIP VARCHAR(50) NULL, DeviceCIID BIGINT NULL,
  Action VARCHAR(50) NULL, RequestURL NVARCHAR(400) NULL, Severity VARCHAR(20) NULL,
  RowHash CHAR(32) NULL,
  CONSTRAINT FK_SecLog_Src FOREIGN KEY(SourceCIID) REFERENCES CMDB.CI(CIID),
  CONSTRAINT FK_SecLog_Tgt FOREIGN KEY(TargetCIID) REFERENCES CMDB.CI(CIID),
  CONSTRAINT FK_SecLog_Dev FOREIGN KEY(DeviceCIID) REFERENCES CMDB.CI(CIID))""")
    cur.execute("IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_SecLog_TicketNo') "
                "CREATE INDEX IX_SecLog_TicketNo ON ITSM.SecurityIncidentLog(TicketNo)")


def ensure_datasource(cur, apply):
    cur.execute("SELECT DataSourceID FROM CMDB.DataSource WHERE SourceCode=?", SOURCE_CODE)
    row = cur.fetchone()
    if row:
        return row[0]
    if not apply:
        return None
    cur.execute("INSERT INTO CMDB.DataSource(SourceCode,SourceName,SourceType,Priority,Status,CreatedAt) "
                "OUTPUT INSERTED.DataSourceID VALUES(?,?,?,?,?,SYSUTCDATETIME())",
                SOURCE_CODE, "SOC 資安INC工作流", "FILE", 4, "Active")
    return cur.fetchone()[0]


def build_indexes(cur, ds_id):
    """既有 CMDB.CI 的 match_key→CIID：取 norm_host(CIName) 與本來源 ExternalID。"""
    mk2id: dict[str, int] = {}
    cur.execute("SELECT CIID, CIName FROM CMDB.CI")
    for cid, name in cur.fetchall():
        mk = norm_host(name)
        if mk:
            mk2id.setdefault(mk, cid)
    ext_ids: dict[str, int] = {}
    if ds_id is not None:
        cur.execute("SELECT ExternalID, CIID FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)
        for ext, cid in cur.fetchall():
            if ext:
                ext_ids[ext] = cid
                mk2id.setdefault(ext, cid)
    ip2id: dict[str, int] = {}
    try:
        cur.execute("SELECT CIID, IPAddress FROM CMDB.Server WHERE IPAddress IS NOT NULL")
        for cid, ip in cur.fetchall():
            for token in str(ip).replace(";", ",").split(","):
                token = token.strip()
                if token:
                    ip2id.setdefault(token, cid)
    except Exception:
        pass
    return mk2id, ip2id, ext_ids


def create_ci(cur, name, match_key):
    cur.execute(
        "INSERT INTO CMDB.CI(CIName,CIClassID,Description,LifecycleStatus,CreatedAt) "
        "OUTPUT INSERTED.CIID VALUES(?,?,?,?,SYSUTCDATETIME())",
        (name or match_key)[:200], CLASS_SERVER, "SOC 事件發現，清單未收", "Discovered")
    cid = cur.fetchone()[0]
    cur.execute("INSERT INTO CMDB.CIDataSource(CIID,DataSourceID,ExternalID,FirstSeenAt,LastSeenAt,"
                "ConfidenceScore,IsPrimarySource,CreatedAt) "
                "VALUES(?,?,?,SYSUTCDATETIME(),SYSUTCDATETIME(),?,?,SYSUTCDATETIME())",
                cid, create_ci.ds_id, match_key, 60, 0)
    return cid


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--dir", default=str(soc_inc.DEFAULT_DIR))
    ap.add_argument("--period", default=None)
    args = ap.parse_args()
    root = Path(args.dir)

    print(f"[1/5] 解析 {root} …")
    logs = soc_inc.load_logs(root)
    if args.period:
        logs = logs[logs["period"] == args.period].reset_index(drop=True)
    if logs.empty:
        print("沒有資料。"); return
    docx = soc_inc.build_docx_map(root)
    tickets = soc_inc.build_tickets(logs, docx)

    cn = get_conn(); cur = cn.cursor(); cur.fast_executemany = True
    ds_id = ensure_datasource(cur, args.apply)
    create_ci.ds_id = ds_id
    print(f"[2/5] DataSource '{SOURCE_CODE}' = {ds_id}")
    mk2id, ip2id, ext_ids = build_indexes(cur, ds_id)
    print(f"  索引：CIName/ExternalID={len(mk2id)}、Server IP={len(ip2id)}")

    # 需補建的 DISCOVERED 主機（去重 by match_key）
    new_disc: dict[str, str] = {}
    n_ext = 0

    def plan_resolve(name, ip, role):
        nonlocal n_ext
        cid, mk = soc_inc.resolve_ci(name, ip, mk2id, ip2id)
        if cid is not None:
            return cid
        if not (name or ip):
            return None
        if classify_orphan([ip] if ip else [], role) == "EXTERNAL":
            n_ext += 1
            return None
        if mk and mk not in new_disc:
            new_disc[mk] = name or ip                 # 待建
        return None

    for r in logs.itertuples(index=False):
        plan_resolve(r.src_name, r.src_ip, "來源")
        plan_resolve(r.tgt_name, r.tgt_ip, "目標")
        plan_resolve(r.dev_name, r.dev_ip, "設備")

    print(f"[3/5] 對回既有 CI 之外：待建 DISCOVERED CI={len(new_disc)}、"
          f"外部攻擊者(不建CI)出現={n_ext} 次")

    if not args.apply:
        print("\n[dry-run] 未寫入。工單樣本：")
        print(tickets.head(8)[["inc_no", "title", "event_count", "target_ips"]].to_string(index=False))
        cn.rollback(); cn.close(); return

    print("[4/5] 建表 + 補建 DISCOVERED CI …")
    ensure_ddl(cur)
    for mk, name in new_disc.items():
        if mk in ext_ids:
            continue
        cid = create_ci(cur, name, mk)
        mk2id[mk] = cid
    cn.commit()

    # 重新解析（含新建 CI）並寫入
    def rid(name, ip, role):
        cid, _ = soc_inc.resolve_ci(name, ip, mk2id, ip2id)
        return cid

    # 清舊 SOC 資料（可重跑）
    cur.execute("DELETE FROM ITSM.SecurityIncidentLog")
    cur.execute("DELETE FROM ITSM.SecurityTicket")

    # 工單主要目標 CIID
    tgt_ids = [rid(r.tgt_name, r.tgt_ip, "目標") for r in logs.itertuples(index=False)]
    logs2 = logs.assign(_tgt=tgt_ids)
    prim = {}
    for inc, g in logs2.groupby("inc_no"):
        v = [x for x in g["_tgt"] if x is not None]
        prim[inc] = max(set(v), key=v.count) if v else None

    trows = [(_s(t.inc_no), _s(t.title)[:400] if _s(t.title) else None, _s(t.period),
              _i(t.event_count), _s(t.first_time), _s(t.last_time),
              _s(t.attacker_ips)[:400] if _s(t.attacker_ips) else None,
              _s(t.attacker_countries)[:200] if _s(t.attacker_countries) else None,
              _s(t.target_hosts)[:1000] if _s(t.target_hosts) else None,
              _s(t.target_ips)[:400] if _s(t.target_ips) else None, _i(prim.get(t.inc_no)),
              None, _s(t.predict)[:1000] if _s(t.predict) else None,
              _s(t.docx_path)[:500] if _s(t.docx_path) else None)
             for t in tickets.itertuples(index=False)]
    cur.executemany(
        "INSERT INTO ITSM.SecurityTicket(TicketNo,Name,Period,EventCount,FirstTime,LastTime,"
        "AttackerIPs,AttackerCountries,TargetHosts,TargetIPs,AffectedCIID,Status,FixResult,DocxPath)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", trows)

    print("[5/5] 寫入日誌列 …")
    lrows = []
    for r in logs.itertuples(index=False):
        lrows.append((_s(r.inc_no), _s(r.period), _s(r.event_time),
                      _s(r.title)[:400] if _s(r.title) else None, _s(r.protocol),
                      _s(r.src_name)[:200] if _s(r.src_name) else None, _s(r.src_ip),
                      _i(rid(r.src_name, r.src_ip, "來源")),
                      _s(r.tgt_name)[:200] if _s(r.tgt_name) else None, _s(r.tgt_ip),
                      _i(rid(r.tgt_name, r.tgt_ip, "目標")),
                      _s(r.dev_name)[:200] if _s(r.dev_name) else None, _s(r.dev_ip),
                      _i(rid(r.dev_name, r.dev_ip, "設備")),
                      _s(r.action)[:50] if _s(r.action) else None,
                      _s(r.url)[:400] if _s(r.url) else None,
                      _s(r.severity)[:20] if _s(r.severity) else None, _s(r.row_hash)))
    cur.executemany(
        "INSERT INTO ITSM.SecurityIncidentLog(TicketNo,Period,EventTime,Title,Protocol,"
        "SourceName,SourceIP,SourceCIID,TargetName,TargetIP,TargetCIID,"
        "DeviceName,DeviceIP,DeviceCIID,Action,RequestURL,Severity,RowHash)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", lrows)
    cn.commit()

    print(f"完成！ITSM.SecurityTicket={len(trows)}, SecurityIncidentLog={len(lrows)}；"
          f"新建 DISCOVERED CI={len(new_disc)}")
    cn.close()


if __name__ == "__main__":
    main()
