"""ChatCMDB 載入器共用工具：連線、字串淨化、依 DataSource 清空（供重跑清掉重灌）。

這兩份外部系統清單（電腦資產、ArProHostInfo）日後會持續提供，
因此每個載入器都以「自己的 DataSource」為界，可乾淨地整批清掉再重灌。
"""
from __future__ import annotations

import json
from pathlib import Path

import pyodbc

ROOT = Path(__file__).resolve().parent.parent
CHAT_DB = "ChatCMDB"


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


def _in_chunks(seq, n=1000):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def purge_datasource(cur, ds_id: int) -> dict:
    """把某 DataSource 匯入的 CI 與其附屬資料整批刪除（依 FK 由子到父）。

    刪除順序：子表(Server/VM/Network/...) → CIDataSource → Relationship(兩端) →
             CMDB.CI → 其專屬 ASSET.Asset。回傳各步筆數。
    """
    if ds_id is None:
        return {}
    cur.execute("SELECT CIID FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)
    ciids = [r[0] for r in cur.fetchall()]
    stats = {"ci": 0, "asset": 0, "subtype": 0}
    if not ciids:
        cur.execute("DELETE FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)
        return stats

    # 這批 CI 專屬的 Asset（稍後最後刪，因 CMDB.CI.AssetID → ASSET.Asset）
    asset_ids = []
    for chunk in _in_chunks(ciids):
        q = ",".join("?" for _ in chunk)
        cur.execute(f"SELECT AssetID FROM CMDB.CI WHERE AssetID IS NOT NULL AND CIID IN ({q})", *chunk)
        asset_ids += [r[0] for r in cur.fetchall()]

    subtypes = ["Server", "VirtualMachine", "NetworkDevice", "Storage",
                "DatabaseInstance", "Application", "Service"]
    for chunk in _in_chunks(ciids):
        q = ",".join("?" for _ in chunk)
        for t in subtypes:
            cur.execute(f"DELETE FROM CMDB.{t} WHERE CIID IN ({q})", *chunk)
            stats["subtype"] += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
        cur.execute(f"DELETE FROM CMDB.Relationship WHERE ParentCIID IN ({q}) OR ChildCIID IN ({q})",
                    *chunk, *chunk)

    cur.execute("DELETE FROM CMDB.CIDataSource WHERE DataSourceID=?", ds_id)

    for chunk in _in_chunks(ciids):
        q = ",".join("?" for _ in chunk)
        cur.execute(f"DELETE FROM CMDB.CI WHERE CIID IN ({q})", *chunk)
        stats["ci"] += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0

    asset_ids = list(dict.fromkeys(asset_ids))
    for chunk in _in_chunks(asset_ids):
        q = ",".join("?" for _ in chunk)
        cur.execute(f"DELETE FROM ASSET.Asset WHERE AssetID IN ({q})", *chunk)
        stats["asset"] += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0

    return stats
