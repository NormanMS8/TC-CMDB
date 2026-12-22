/* ============================================================
   ChatCMDB — 系統別／TISAC_F202_Code 分類覆蓋層
   來源：docs/系統別_YYYYMMDD-nonLock.xlsx，由 load_syscat_chatcmdb.py 寫入。
   這份清單是既有三來源（ArPro探索/電腦資產/配置表）比對後的主機疊圖，只對回既有
   CMDB.CI，不補建新 CI；本檔供 SSMS 檢視/建置；loader 亦內建等冪 DDL，兩者一致。
   ============================================================ */
USE [ChatCMDB];
GO

IF NOT EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'GOV')
    EXEC('CREATE SCHEMA [GOV]');
GO

/* ---------- 系統別→TISAC碼字典（持久保留，loader 只新增不覆蓋既有筆） ---------- */
IF OBJECT_ID(N'GOV.SystemCategory', N'U') IS NULL
CREATE TABLE GOV.SystemCategory (
    CategoryCode   NVARCHAR(100) NOT NULL PRIMARY KEY,   -- 例：中央雲 / EMM / MCNS
    CategoryName   NVARCHAR(200) NULL,                   -- 待 Google 表回填正式名稱
    TisacF202Code  NVARCHAR(50)  NULL,                   -- 例：A0105（對應 Google 表 TISAC_A01xx 分頁）
    CodeNote       NVARCHAR(400) NULL,
    CodeSource     VARCHAR(20)   NULL,                   -- XLSX_20260929 / GOOGLE_SHEET
    UpdatedAt      DATETIME2 DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- 來源列（1 列 = xlsx 1 列），CIID 對回既有 CMDB.CI ---------- */
IF OBJECT_ID(N'GOV.CISystemCategory', N'U') IS NULL
CREATE TABLE GOV.CISystemCategory (
    RowID              BIGINT IDENTITY(1,1) PRIMARY KEY,
    RowNum             INT NOT NULL,                     -- xlsx 列號（同批次內穩定，跨批次會位移）
    AppearIn           NVARCHAR(100) NULL,                -- 出現於（ArPro/電腦資產/配置表 組合）
    DevicePurpose      NVARCHAR(200) NULL,                -- 配置.設備用途
    SystemCategoryRaw  NVARCHAR(200) NULL,                -- 系統別原始字串（可能逗號多值）
    TisacF202CodeRaw   NVARCHAR(100) NULL,                -- TISAC_F202_Code 原始字串
    AssetComputerName  NVARCHAR(200) NULL,
    ConfigHostname     NVARCHAR(200) NULL,
    ArpIP              VARCHAR(50)  NULL,
    AssetIP            NVARCHAR(100) NULL,
    ConfigMgmtIP       NVARCHAR(200) NULL,                -- 偶含多行 VIP/子網 備註，非純 IP
    FixedIP            VARCHAR(5)   NULL,                 -- Y/N
    AssetLogin         NVARCHAR(100) NULL,
    NetworkZone        NVARCHAR(100) NULL,
    HostRaw            NVARCHAR(200) NULL,                -- 用於比對的主機名（config優先，其次asset）
    MatchKey           NVARCHAR(200) NULL,                -- norm_host(HostRaw)
    RecordStatus       VARCHAR(10)  NULL,                 -- ACTIVE / PENDING(系統別='no') / DELETED(系統別='不存在')
    DeletedAt          DATE NULL,                          -- RecordStatus=DELETED 時固定填 2000-01-01
    MatchStatus        VARCHAR(10)  NULL,                 -- MATCHED / UNMATCHED
    MatchBy            VARCHAR(10)  NULL,                 -- hostname / ip
    CIID               BIGINT NULL,
    CreatedAt          DATETIME2 DEFAULT SYSUTCDATETIME(),
    CONSTRAINT FK_CISysCat_CI FOREIGN KEY (CIID) REFERENCES CMDB.CI(CIID)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_CISysCat_CIID')
    CREATE INDEX IX_CISysCat_CIID ON GOV.CISystemCategory(CIID);
GO

/* ---------- 系統別/TISAC碼逗號展開後的配對（僅 ACTIVE 列會有資料） ---------- */
IF OBJECT_ID(N'GOV.CISystemCategoryMap', N'U') IS NULL
CREATE TABLE GOV.CISystemCategoryMap (
    MapID               BIGINT IDENTITY(1,1) PRIMARY KEY,
    CISystemCategoryID  BIGINT NOT NULL,
    SystemCategory      NVARCHAR(100) NOT NULL,           -- 展開後的單一系統別值
    TisacF202Code       NVARCHAR(50)  NULL,                -- 展開後對應的單一 TISAC 碼（可為 NULL）
    CONSTRAINT FK_CISysCatMap_Row FOREIGN KEY (CISystemCategoryID)
        REFERENCES GOV.CISystemCategory(RowID)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_CISysCatMap_Row')
    CREATE INDEX IX_CISysCatMap_Row ON GOV.CISystemCategoryMap(CISystemCategoryID);
GO
