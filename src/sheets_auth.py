"""Google Sheets API 連線共用（服務帳戶憑證）。

金鑰檔（服務帳戶 JSON）放在專案根目錄，檔名以 my-project*.json / *service-account*.json /
gcp_*.json 命名（見 .gitignore，絕對不要進版控）。把該服務帳戶的 email 加進 Google 表
「共用」給編輯者權限，才能寫入。
"""
from __future__ import annotations

from pathlib import Path

from google.oauth2.service_account import Credentials
from googleapiclient.discovery import build

ROOT = Path(__file__).resolve().parent.parent
SCOPES = ["https://www.googleapis.com/auth/spreadsheets"]
SHEET_ID = "1zwGh5BqOgOOq5iC2_ShkvfCgDxKbVDpaOw3tyl4uOe4"


def find_key_file() -> Path:
    for pattern in ("my-project*.json", "*service-account*.json", "gcp_*.json"):
        matches = list(ROOT.glob(pattern))
        if matches:
            return matches[0]
    raise SystemExit(
        "找不到 Google 服務帳戶金鑰 JSON（預期檔名如 my-project*.json，放在專案根目錄）。")


def get_sheets_service():
    key = find_key_file()
    creds = Credentials.from_service_account_file(str(key), scopes=SCOPES)
    return build("sheets", "v4", credentials=creds)
