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

:: 3) 建立正規化核心模型 cmdb.*（CI 主表 / 別名 / 關係 / 資安事件 / 待盤點）
::    會另輸出 docs\待盤點清單.csv（SOC 看得到、清單未收的我方資產）
python src/build_cmdb_model.py

:: 4) 在 SSMS 執行 sql/04_add_constraints.sql 建 PK/FK
```

## 其他來源系統匯入（兩份清單 × 兩個資料庫）

除了高公局配置表，另有兩份由別的系統匯出、且**日後會持續提供**的清單。為了比較
兩個資料庫的適用性，兩份清單都**同時匯入兩個資料庫**，各以該庫的原生模型表示：

| 來源檔（外部系統）                  | 內容                                   |
|-------------------------------------|----------------------------------------|
| `電腦資產(YYYYMMDD).xlsx`           | 神網端點盤點（191 台：筆電/桌機 + 伺服器）|
| `ArProHostInfo_YYYYMMDD.xlsx`       | ARP/交換器探索（472 筆 IP/MAC）        |

|          | ChatCMDB（類別繼承式，重）                 | TCCMDB（host-match 骨幹，輕）              |
|----------|--------------------------------------------|-------------------------------------------|
| 電腦資產 | 具型別 `CMDB.CI`(+`Server`子表)+`ASSET.Asset`；筆電/桌機→**Workstation** 類別、伺服器→**Server** 類別 | `cmdb.pc_asset` 來源表，以主機名/IP 對回 `cmdb.ci` |
| ArProHostInfo | `CMDB.CI`(Configuration Item)+`Server`子表(IP)，DataSource=`ARPHOST_XLSX` | `cmdb.arp_discovery` 來源表，以 IP 對回 `cmdb.ci` |

- **ChatCMDB** 把外部清單做成「一等公民」的具型別 CI 與資產；以各自 `DataSource`
  為界，`ExternalID` 去重，可重跑，並支援 `--reset` 清掉整批重灌。
- **TCCMDB** 沿用「骨幹 + 以 `ci_id` 掛接的來源表」風格（同 `security_incident`），
  外部清單建成 `cmdb.pc_asset` / `cmdb.arp_discovery`，用主機名/IP 對回既有 `cmdb.ci`：
  `matched_ci_id` 有值＝骨幹已收；為空＝潛在待盤點缺口。（`if_exists='replace'` 覆蓋重灌）

### 一鍵清掉重灌（推薦，適合週期性更新的外部清單）

```bat
:: 兩份清單 × 兩個資料庫，全部清掉重灌（ChatCMDB 會先 --reset）
python src/reload_feeds.py

python src/reload_feeds.py --no-reset       :: ChatCMDB 改增量補寫（不清舊）
python src/reload_feeds.py --skip-staging   :: 不重灌 stg.*
```

### 個別執行

```bat
:: 電腦資產 → ChatCMDB（--apply 才寫入；--reset 先清本來源；預設 dry-run）
python src/load_pcasset_chatcmdb.py --apply [--reset]
:: ArProHostInfo → ChatCMDB
python src/load_arpinfo_chatcmdb.py --apply [--reset]
:: 電腦資產 → TCCMDB（需先有 cmdb.ci；replace 覆蓋）
python src/load_pcasset_tccmdb.py
:: ArProHostInfo → TCCMDB
python src/load_arpinfo.py
```

> 註：TCCMDB 來源表只「對回」既有 `cmdb.ci`，不需重建骨幹。骨幹在跑過
> `sql/04_add_constraints.sql` 建 FK 後便無法用 `build_cmdb_model.py` 直接覆蓋
> （`DROP TABLE` 會被 FK 擋），故 `reload_feeds.py` 預設不重建骨幹。

## 系統別／TISAC_F202_Code 分類覆蓋層

`docs/系統別_YYYYMMDD-nonLock.xlsx` 是既有三來源（ArPro探索/電腦資產/配置表）比對後
的主機疊圖，新增「系統別」（內部歸類，如「中央雲」，可能逗號多值）與
「TISAC_F202_Code」（系統別對應到 Google 表 `TISAC_A0101`~`A0108` 分頁代碼的查表
結果，非獨立值）二欄。屬分類覆蓋層、非新資產來源，loader 只對回既有 CI，不補建新 CI。

```bat
:: dry-run 預設，--apply 才寫入
python src/load_syscat_tccmdb.py --apply     :: → cmdb.system_category_dict / host_system_category(_map)
python src/load_syscat_chatcmdb.py --apply   :: → GOV.SystemCategory / GOV.CISystemCategory(Map)（新開 GOV schema）
```

- `record_status`：`ACTIVE`（正常系統別）／`PENDING`（原始值 `no`，尚待判定，之後補值）／
  `DELETED`（原始值「不存在」，軟刪除，`deleted_at` 固定填 `2000-01-01`）。三者皆保留列供稽核。
- 系統別→TISAC碼字典（`system_category_dict` / `GOV.SystemCategory`）**只新增不覆蓋**既有列
  （`MERGE ... WHEN NOT MATCHED`），可重跑不會蓋掉之後手動補上的 `category_name`/`code_note`。
- 目前 12 種系統別中 4 種（中央雲/EMM/EMS/MCNS）已有 TISAC 碼，其餘 8 種暫無（待 Google 表
  `TISAC_A01xx` 分頁確認是尚未同步還是本不需要碼）。

## TISAC 情資初判（Google 表『TISAC_交管組』備份副本）

用 `cmdb.host_system_category_map`（上一節）把 Google 表 `TISAC_A0101`~`A0108` 各分頁的情資，
依分頁代碼接回我方候選主機，初判「情資處理方式」是否須處理。詳見
[docs/情資處理方式_草稿與缺口分析.md](docs/情資處理方式_草稿與缺口分析.md)。

```bat
:: 唯讀：抓 Google 表（公開匯出，免憑證）→ 分型比對 → 輸出本地報表，不寫回
python src/tisac_intel.py
:: → docs/情資處理方式_比對結果.csv

:: 寫回：用服務帳戶憑證，在既有欄位(到H備註)之後新增 4 欄
:: 情資類型／候選主機數／建議_情資處理方式／判斷依據，不動 A~H 任何既有欄位（尤其 E 欄）
python src/tisac_intel_writeback.py             :: dry-run
python src/tisac_intel_writeback.py --apply     :: 實際寫入
```

- 寫入需要 Google 服務帳戶金鑰（JSON，放專案根目錄，檔名 `my-project*.json`；已在
  `.gitignore`，絕對不要進 git），並把該服務帳戶 email 加進 Google 表「共用」給**編輯者**權限。
  見 [src/sheets_auth.py](src/sheets_auth.py)。
- 分型規則在 `docs/intel_rules_草稿.csv`，覆蓋率會隨規則增修而提升；目前規則較少，多數會落在
  「須人工分型」或保守的「須處理」，正常現象（缺資料時寧可標須處理，不猜答案）。

## 關聯查詢網頁（輸入一個線索，彙整所有相關資訊）

只用 Python 標準庫加上 `pyodbc`，不需要另外安裝套件。所有查詢都是唯讀的 SELECT。

```bat
python src/webapp/server.py --open
```

開啟 http://127.0.0.1:8765/ 後，可以輸入：

| 輸入 | 例子 | 會得到什麼 |
|------|------|-----------|
| IP | `10.105.6.71`、`61.60.107.10` | 主機的完整資料，並自動延伸到 Public IP、F5 VIP、內網 IP、備援端 |
| 主機名稱 / 關鍵字 | `n00emm01`、`apache`、`地磅` | 主機名稱完全相同時直接彙整；符合的主機很多時，先列候選清單讓你選 |
| MAC | `00:50:56:9B:DE:B1`、`e81c.ba18.449a` | 用 MAC 反查 IP 和主機 |
| 網段 | `10.104.8.0/28` | 網段內所有已知 IP 的清單 |
| 事件單號 | `INC101786898993` | 事件單內容、事件紀錄，以及目標主機的完整資料 |

結果頁包含：總覽、發現與風險（自動檢核）、網路路徑、來源對照（標出各來源的矛盾）、
資安事件、防火牆規則、CMDB / ChatCMDB、原始紀錄，以及全文掃描（不經關聯推導，直接搜尋所有表的所有文字欄位）。
任何 IP 或主機名稱都可以點擊，直接接著查。結果可以複製成 Markdown 摘要，或下載成 JSON。

- 預設只聽本機（127.0.0.1）。要開放給內網其他電腦，請用 `--host 0.0.0.0`。
- 網頁用 `db_conf.json` 的 `readonly_username` / `readonly_password` 連線，目前是 SQL 帳號
  `tccmdb_reader`，只有 tccmdb、ChatCMDB 的 `db_datareader` 權限。匯入程式仍用 `username` / `password`。
  沒設唯讀帳號時，網頁會退回主帳號，並在啟動時顯示警告。`/api/health` 只回 `{"ok": true/false}`，不透露帳號或資料庫資訊。
- 用 IP 或電腦名稱以外的 DNS 別名連線時，要加 `--allowed-host <名稱>`，否則會回 403（這是防 DNS rebinding 的檢查）。
  如果要重建這個帳號（請把 `<密碼>` 換成新密碼，並同步更新 `db_conf.json`）：
  ```sql
  CREATE LOGIN [tccmdb_reader] WITH PASSWORD = '<密碼>', DEFAULT_DATABASE = [tccmdb], CHECK_POLICY = ON;
  USE [tccmdb];   CREATE USER [tccmdb_reader] FOR LOGIN [tccmdb_reader]; ALTER ROLE db_datareader ADD MEMBER [tccmdb_reader];
  USE [ChatCMDB]; CREATE USER [tccmdb_reader] FOR LOGIN [tccmdb_reader]; ALTER ROLE db_datareader ADD MEMBER [tccmdb_reader];
  ```
- 設計說明見 [docs/關聯查詢介面設計.md](docs/關聯查詢介面設計.md)。

## 在 SSMS 拉關聯圖

1. 物件總管 → 資料庫 `tccmdb` → **資料庫圖表** → 右鍵「新增資料庫圖表」。
2. 加入 `cmdb.ci`、`cmdb.ci_alias`、`cmdb.ci_relationship`、`cmdb.security_incident`。
3. 因為已建 FK，關聯線會自動出現，即可檢視資產與關係的全貌。

## 設計重點（詳見 `docs/資料串連建議.md`）

- 所有表以**標準化主機名稱**（去已知網域尾、去 `$`、轉小寫；純 IP 保留）對回中央 `cmdb.ci`。
- CI 用**永久不變的代理鍵 `ci_id`**，關係只指向它 → 改名也不斷。
- 一台機器的多種寫法（短名/FQDN/AD$/IP）收在 `cmdb.ci_alias` → 補別名即可，不動關係。
- 資安事件的**來源/目標/設備(sensor)三實體各自對回**（`source/target/device_ci_id`），
  避免把事件誤接到偵測設備；先比名稱、再比同列 IP。
- 對不到者自動補建：我方資產 → `DISCOVERED`（進 `docs\待盤點清單.csv`）；
  外部/境外 IP → `EXTERNAL`（不列資產）→ 零孤兒且不汙染盤點。

---

### 給雲端 / Web 版 Claude 使用者的提醒

本 repo 的程式設計為**在你本機（安裝 MSSQL 的那台）執行**。若你想讓 Claude
「直接」幫你連本機資料庫實作，請在該台機器上開 **Claude Code（桌面版或終端機
`claude` 指令）**，把此 repo clone 到本機後在其中對話；Web 版跑在雲端，無法連你
內網的 `E:` 磁碟與 `localhost` 的 MSSQL。匯入/分析邏輯已用你的實際檔案驗證過。
