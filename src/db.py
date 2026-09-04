"""資料庫連線與共用工具。

讀取專案根目錄的 db_conf.json，建立 SQLAlchemy engine。
"""
from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

ROOT = Path(__file__).resolve().parent.parent
CONF_PATH = ROOT / "db_conf.json"


def load_conf() -> dict:
    if not CONF_PATH.exists():
        raise FileNotFoundError(
            f"找不到 {CONF_PATH}。請先複製 db_conf.example.json 為 db_conf.json 並填入帳密。"
        )
    with open(CONF_PATH, "r", encoding="utf-8") as f:
        conf = json.load(f)
    conf.setdefault("driver", "ODBC Driver 17 for SQL Server")
    conf.setdefault("server", "localhost")
    conf.setdefault("database", "tccmdb")
    conf.setdefault("staging_schema", "stg")
    conf.setdefault("core_schema", "cmdb")
    conf.setdefault("encrypt", False)
    conf.setdefault("trust_server_certificate", True)
    return conf


def _odbc_str(conf: dict, database: str | None = None) -> str:
    parts = [
        f"DRIVER={{{conf['driver']}}}",
        f"SERVER={conf['server']}",
        f"DATABASE={database or conf['database']}",
        f"UID={conf['username']}",
        f"PWD={conf['password']}",
    ]
    # ODBC Driver 18 預設強制加密，本機開發常需關閉
    parts.append("Encrypt=yes" if conf.get("encrypt") else "Encrypt=no")
    if conf.get("trust_server_certificate"):
        parts.append("TrustServerCertificate=yes")
    return ";".join(parts)


def get_engine(database: str | None = None) -> Engine:
    """建立連到指定資料庫的 engine（預設為 conf['database']）。"""
    conf = load_conf()
    odbc = _odbc_str(conf, database)
    url = "mssql+pyodbc:///?odbc_connect=" + urllib.parse.quote_plus(odbc)
    # fast_executemany 大幅加速批次寫入
    return create_engine(url, fast_executemany=True)


def ensure_database(conf: dict | None = None) -> None:
    """若目標資料庫不存在則建立（連到 master 執行）。"""
    conf = conf or load_conf()
    dbname = conf["database"]
    master = get_engine(database="master")
    # CREATE DATABASE 不能在交易區塊內執行
    with master.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        exists = conn.execute(
            text("SELECT database_id FROM sys.databases WHERE name = :n"),
            {"n": dbname},
        ).first()
        if not exists:
            conn.execute(text(f"CREATE DATABASE [{dbname}]"))
            print(f"[db] 已建立資料庫 {dbname}")
        else:
            print(f"[db] 資料庫 {dbname} 已存在")
    master.dispose()


def ensure_schema(engine: Engine, schema: str) -> None:
    with engine.begin() as conn:
        conn.execute(
            text(
                "IF NOT EXISTS (SELECT 1 FROM sys.schemas WHERE name = :s) "
                "EXEC('CREATE SCHEMA [' + :s + ']')"
            ),
            {"s": schema},
        )


_INVALID = re.compile(r"[^0-9A-Za-z_一-鿿]")


def sanitize_identifier(name: str, maxlen: int = 100) -> str:
    """把工作表/欄位名稱轉為安全的 SQL 識別字（保留中文）。"""
    name = str(name).strip()
    name = _INVALID.sub("_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    if not name:
        name = "col"
    if name[0].isdigit():
        name = "_" + name
    return name[:maxlen]
