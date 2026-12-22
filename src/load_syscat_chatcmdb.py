"""把『系統別』分類清單（docs/系統別_YYYYMMDD-nonLock.xlsx）載入 ChatCMDB。

這份清單是既有三來源（ArPro探索/電腦資產/配置表）比對後的主機疊圖，新增系統別／
TISAC_F202_Code 二欄，屬於既有資產的「分類覆蓋層」，不是新資產來源，因此本 loader
只對回既有 CMDB.CI，不補建新 CI（與 load_soc_inc_chatcmdb 的 DISCOVERED 補建邏輯不同，
比照電腦資產/ArProHostInfo 已建好的 CI 為準）。

新開 GOV schema（比照 ITSM 先例，不與事件領域混）：
  GOV.SystemCategory       系統別→TISAC碼字典（持久保留，MERGE 只新增不覆蓋既有筆）
  GOV.CISystemCategory     1 列 = xlsx 1 列，CIID FK → CMDB.CI（可為 NULL＝未對回）
  GOV.CISystemCategoryMap  系統別/TISAC碼逗號展開後的配對（僅 ACTIVE 列），FK → CISystemCategory

record_status：ACTIVE／PENDING（'no'，尚待判定）／DELETED（'不存在'，軟刪除，
DeletedAt 固定填 2000-01-01）。PENDING/DELETED 都保留列供稽核，但不展開進 Map。
可重跑：每次先清空 GOV.CISystemCategoryMap / GOV.CISystemCategory 再重寫。

用法：
  python src/load_syscat_chatcmdb.py            # dry-run
  python src/load_syscat_chatcmdb.py --apply    # 實際寫入 ChatCMDB
"""
from __future__ import annotations

import argparse
from pathlib import Path

from db import load_conf
from hostmatch import norm_host
import syscat

CHAT_DB = "ChatCMDB"


def get_conn():
    conf = load_conf()
    cs = (f"DRIVER={{{conf['driver']}}};SERVER={conf['server']};DATABASE={CHAT_DB};"
          f"UID={conf['username']};PWD={conf['password']};Encrypt=no;TrustServerCertificate=yes")
    import pyodbc
    return pyodbc.connect(cs, autocommit=False)


def _n(v):
    """空字串 → None（NVARCHAR 欄位寫 NULL 比較乾淨）。"""
    return v if v not in ("", None) else None


def ensure_ddl(cur):
    cur.execute("IF NOT EXISTS(SELECT 1 FROM sys.schemas WHERE name='GOV') EXEC('CREATE SCHEMA [GOV]')")
    cur.execute("""
IF OBJECT_ID('GOV.SystemCategory','U') IS NULL
CREATE TABLE GOV.SystemCategory(
  CategoryCode   NVARCHAR(100) NOT NULL PRIMARY KEY,
  CategoryName   NVARCHAR(200) NULL,
  TisacF202Code  NVARCHAR(50)  NULL,
  CodeNote       NVARCHAR(400) NULL,
  CodeSource     VARCHAR(20)   NULL,
  UpdatedAt      DATETIME2 DEFAULT SYSUTCDATETIME())""")
    cur.execute("""
IF OBJECT_ID('GOV.CISystemCategory','U') IS NULL
CREATE TABLE GOV.CISystemCategory(
  RowID BIGINT IDENTITY(1,1) PRIMARY KEY, RowNum INT NOT NULL,
  AppearIn NVARCHAR(100) NULL, DevicePurpose NVARCHAR(200) NULL,
  SystemCategoryRaw NVARCHAR(200) NULL, TisacF202CodeRaw NVARCHAR(100) NULL,
  AssetComputerName NVARCHAR(200) NULL, ConfigHostname NVARCHAR(200) NULL,
  ArpIP VARCHAR(50) NULL, AssetIP NVARCHAR(100) NULL, ConfigMgmtIP NVARCHAR(200) NULL,
  FixedIP VARCHAR(5) NULL, AssetLogin NVARCHAR(100) NULL, NetworkZone NVARCHAR(100) NULL,
  HostRaw NVARCHAR(200) NULL, MatchKey NVARCHAR(200) NULL,
  RecordStatus VARCHAR(10) NULL, DeletedAt DATE NULL,
  MatchStatus VARCHAR(10) NULL, MatchBy VARCHAR(10) NULL,
  CIID BIGINT NULL,
  CreatedAt DATETIME2 DEFAULT SYSUTCDATETIME(),
  CONSTRAINT FK_CISysCat_CI FOREIGN KEY(CIID) REFERENCES CMDB.CI(CIID))""")
    cur.execute("""
IF OBJECT_ID('GOV.CISystemCategoryMap','U') IS NULL
CREATE TABLE GOV.CISystemCategoryMap(
  MapID BIGINT IDENTITY(1,1) PRIMARY KEY,
  CISystemCategoryID BIGINT NOT NULL,
  SystemCategory NVARCHAR(100) NOT NULL,
  TisacF202Code NVARCHAR(50) NULL,
  CONSTRAINT FK_CISysCatMap_Row FOREIGN KEY(CISystemCategoryID)
    REFERENCES GOV.CISystemCategory(RowID))""")
    cur.execute("IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_CISysCat_CIID') "
                "CREATE INDEX IX_CISysCat_CIID ON GOV.CISystemCategory(CIID)")
    cur.execute("IF NOT EXISTS(SELECT 1 FROM sys.indexes WHERE name='IX_CISysCatMap_Row') "
                "CREATE INDEX IX_CISysCatMap_Row ON GOV.CISystemCategoryMap(CISystemCategoryID)")


def merge_dict(cur, dict_rows: list[dict]):
    """只新增字典裡沒有的系統別代碼，不覆蓋既有列（保留人工補的 CategoryName 等）。"""
    for d in dict_rows:
        cur.execute("""
MERGE GOV.SystemCategory AS t
USING (SELECT ? AS CategoryCode) AS s
ON t.CategoryCode = s.CategoryCode
WHEN NOT MATCHED THEN
  INSERT(CategoryCode, TisacF202Code, CodeNote, CodeSource)
  VALUES(?, ?, ?, ?);""",
                    d["category_code"], d["category_code"], d["tisac_f202_code"],
                    d["code_note"], d["code_source"])


def build_indexes(cur):
    """既有 CMDB.CI 的 match_key→CIID、Server.IPAddress→CIID。"""
    mk2id: dict[str, int] = {}
    cur.execute("SELECT CIID, CIName FROM CMDB.CI")
    for cid, name in cur.fetchall():
        mk = norm_host(name)
        if mk:
            mk2id.setdefault(mk, cid)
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
    return mk2id, ip2id


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--file", help="來源 xlsx（預設 docs/系統別_20260929-nonLock.xlsx）")
    args = ap.parse_args()
    xlsx = Path(args.file) if args.file else syscat.DEFAULT_XLSX
    if not xlsx.is_absolute():
        xlsx = syscat.ROOT / xlsx

    print(f"[1/4] 解析 {xlsx.name} …")
    rows = syscat.load_rows(xlsx)
    dict_rows = syscat.build_dict_rows(rows)
    n_active = int((rows["record_status"] == "ACTIVE").sum())
    n_pending = int((rows["record_status"] == "PENDING").sum())
    n_deleted = int((rows["record_status"] == "DELETED").sum())
    print(f"  {len(rows)} 列：ACTIVE={n_active}、PENDING(no,待判定)={n_pending}、"
          f"DELETED(不存在,軟刪除)={n_deleted}")
    print(f"  系統別字典（去重）：{len(dict_rows)} 筆")

    cn = get_conn()
    cur = cn.cursor()
    mk2id, ip2id = build_indexes(cur)
    print(f"[2/4] CMDB.CI：{len(mk2id)} 個 CIName match_key、{len(ip2id)} 個 Server IP，供對回")

    resolved = []
    for r in rows.itertuples(index=False):
        matched, match_by = syscat.resolve_match(r.match_key, r.ip_candidates, mk2id, ip2id)
        resolved.append((r, matched, match_by))

    n_match = sum(1 for _, m, _ in resolved if m is not None)
    by: dict[str, int] = {}
    for _, m, mb in resolved:
        if m is not None:
            by[mb] = by.get(mb, 0) + 1
    print(f"[3/4] 對回既有 CI（MATCHED）：{n_match}/{len(resolved)}（依 {by}）；"
          f"未對回（UNMATCHED）：{len(resolved) - n_match}")

    if not args.apply:
        print("\n[dry-run] 未寫入。加 --apply 實際寫入。以下為樣本：")
        for r, m, mb in resolved[:8]:
            print(f"  {r.host_raw!r:30} 系統別={r.system_category_raw!r:12} "
                  f"TISAC={r.tisac_f202_code_raw!r:10} status={r.record_status:8} "
                  f"→ CIID={m}({mb})")
        cn.rollback(); cn.close()
        return

    print(f"[4/4] 寫入 ChatCMDB …")
    ensure_ddl(cur)
    merge_dict(cur, dict_rows)
    cn.commit()

    # 可重跑：先清子表再清主表
    cur.execute("DELETE FROM GOV.CISystemCategoryMap")
    cur.execute("DELETE FROM GOV.CISystemCategory")

    n_map = 0
    for r, matched, match_by in resolved:
        cur.execute("""
INSERT INTO GOV.CISystemCategory(
  RowNum, AppearIn, DevicePurpose, SystemCategoryRaw, TisacF202CodeRaw,
  AssetComputerName, ConfigHostname, ArpIP, AssetIP, ConfigMgmtIP, FixedIP,
  AssetLogin, NetworkZone, HostRaw, MatchKey, RecordStatus, DeletedAt,
  MatchStatus, MatchBy, CIID)
OUTPUT INSERTED.RowID
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    r.row_num, _n(r.appear_in), _n(r.device_purpose),
                    _n(r.system_category_raw), _n(r.tisac_f202_code_raw),
                    _n(r.asset_computer_name), _n(r.config_hostname),
                    _n(r.arp_ip), _n(r.asset_ip), _n(r.config_mgmt_ip), _n(r.fixed_ip),
                    _n(r.asset_login), _n(r.network_zone), _n(r.host_raw), _n(r.match_key),
                    r.record_status, r.deleted_at,
                    "MATCHED" if matched else "UNMATCHED", match_by, matched)
        row_id = cur.fetchone()[0]
        for cat, code in r.category_pairs:
            cur.execute(
                "INSERT INTO GOV.CISystemCategoryMap(CISystemCategoryID, SystemCategory, TisacF202Code) "
                "VALUES(?,?,?)", row_id, cat, code)
            n_map += 1
    cn.commit()

    print(f"完成！GOV.SystemCategory（新增部分，共 {len(dict_rows)} 種）、"
          f"GOV.CISystemCategory={len(resolved)}、GOV.CISystemCategoryMap={n_map}")
    cn.close()


if __name__ == "__main__":
    main()
