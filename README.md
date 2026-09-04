# TC-CMDB — 中央雲資產管理資料庫

從「資料匯入 + 串連分析」起步的 CMDB。把高公局雲端案配置表（Excel 多工作表）與
各式 CSV（CI 關係、SOC 資安事件）匯入 MSSQL，建立可在 SQL Server Management Studio
（SSMS）拉出關聯圖的正規化模型。

## 專案結構

```
TC-CMDB/
├── db_conf.example.json      # 連線設定範本（複製成 db_conf.json 填帳密）
├── requirements.txt
├── src/
│   ├── db.py                 # 連線 / 建庫 / 識別字淨化
│   ├── import_data.py        # 把每個工作表 & CSV 各建一張表匯入 stg.*
│   ├── analyze_folder.py     # 離線分析：剖析欄位、找出可串連的鍵，輸出報告
│   └── build_cmdb_model.py   # 從 stg.* 建正規化核心 cmdb.*（CI/別名/關係/事件）
├── sql/
│   ├── 01_create_database.sql
│   ├── 03_cmdb_core.sql      # 核心模型參考範本（含說明）
│   └── 04_add_constraints.sql# 建 PK/FK 供 SSMS 畫圖
└── docs/
    └── 資料串連建議.md        # 依實際資料分析的串連策略（重點必讀）
```

## 前置需求（在裝有 MSSQL 的 Windows 機器上）

1. 安裝 **ODBC Driver 17 (或 18) for SQL Server**。
2. 安裝 Python 3.10+，然後：
   ```bat
   pip install -r requirements.txt
   ```
3. 複製設定檔並填入帳密（此檔已被 `.gitignore` 排除，不會進 git）：
   ```bat
   copy db_conf.example.json db_conf.json
   ```
   `db_conf.json` 內容範例：
   ```json
   {
     "driver": "ODBC Driver 17 for SQL Server",
     "server": "localhost",
     "database": "tccmdb",
     "username": "sa",
     "password": "goodMAN",
     "data_dir": "E:/TC-CMDB",
     "staging_schema": "stg",
     "core_schema": "cmdb"
   }
   ```

## 使用步驟

```bat
:: 1) 先離線分析資料夾，看各表如何串連（會產生 analysis_report.md）
python src/analyze_folder.py --dir "E:/TC-CMDB"

:: 2) 把每個工作表 / CSV 各建一張表匯入 staging（自動建庫 tccmdb 與 stg schema）
python src/import_data.py

:: 3) 建立正規化核心模型 cmdb.*（CI 主表 / 別名 / 關係 / 資安事件）
python src/build_cmdb_model.py

:: 4) 在 SSMS 執行 sql/04_add_constraints.sql 建 PK/FK
```

## 在 SSMS 拉關聯圖

1. 物件總管 → 資料庫 `tccmdb` → **資料庫圖表** → 右鍵「新增資料庫圖表」。
2. 加入 `cmdb.ci`、`cmdb.ci_alias`、`cmdb.ci_relationship`、`cmdb.security_incident`。
3. 因為已建 FK，關聯線會自動出現，即可檢視資產與關係的全貌。

## 設計重點（詳見 `docs/資料串連建議.md`）

- 所有表以**標準化主機名稱**（去網域、去 `$`、轉小寫）對回中央 `cmdb.ci`。
- CI 用**永久不變的代理鍵 `ci_id`**，關係只指向它 → 改名也不斷。
- 一台機器的多種寫法收在 `cmdb.ci_alias` → 補別名即可，不動關係。
- 資安事件對不到清單的主機**自動補建為 discovered CI** → 零孤兒。

---

### 給雲端 / Web 版 Claude 使用者的提醒

本 repo 的程式設計為**在你本機（安裝 MSSQL 的那台）執行**。若你想讓 Claude
「直接」幫你連本機資料庫實作，請在該台機器上開 **Claude Code（桌面版或終端機
`claude` 指令）**，把此 repo clone 到本機後在其中對話；Web 版跑在雲端，無法連你
內網的 `E:` 磁碟與 `localhost` 的 MSSQL。匯入/分析邏輯已用你的實際檔案驗證過。
