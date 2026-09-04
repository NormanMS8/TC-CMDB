/* ============================================================
   TC-CMDB 核心模型（參考範本）
   目的：提供一個「中央 CI 主表 + 關係表」的骨架，
        讓所有 staging 表都能對應回來，避免關係斷裂，
        並且有實體 PK/FK 供 SSMS 資料庫圖表畫出關聯線。
   使用：先跑 import_data.py 匯入 stg.*，再依實際欄位
        調整下方的 INSERT ... SELECT 對應（見檔尾註解）。
   ============================================================ */
USE [tccmdb];
GO

/* ---------- 1. CI 類型字典 ---------- */
IF OBJECT_ID(N'cmdb.ci_type', N'U') IS NULL
CREATE TABLE cmdb.ci_type (
    ci_type_id   INT IDENTITY(1,1) PRIMARY KEY,
    type_code    NVARCHAR(50)  NOT NULL UNIQUE,   -- 例：SERVER / VM / CLUSTER / STORAGE / NETWORK / APP / SERVICE
    type_name    NVARCHAR(100) NOT NULL
);
GO

/* ---------- 2. CI 主表（每個資產一列、代理鍵永久不變）---------- */
IF OBJECT_ID(N'cmdb.ci', N'U') IS NULL
CREATE TABLE cmdb.ci (
    ci_id        INT IDENTITY(1,1) PRIMARY KEY,   -- 穩定代理鍵：關係一律指向它
    ci_type_id   INT NULL,
    ci_name      NVARCHAR(200) NOT NULL,          -- 顯示名稱（主機名/系統名…）
    -- 下面幾個是「不會變」的商業鍵，用來把各表比對回同一個 CI（能填就填）
    asset_tag    NVARCHAR(100) NULL,              -- 資產編號
    serial_no    NVARCHAR(100) NULL,              -- 序號
    match_key    NVARCHAR(200) NULL,              -- 標準化後的比對鍵（去空白/大小寫）
    -- 常用屬性（依實際欄位增修）
    ip_address   NVARCHAR(100) NULL,
    environment  NVARCHAR(50)  NULL,              -- 正式/測試/開發
    status       NVARCHAR(50)  NULL,
    source_ref   NVARCHAR(200) NULL,              -- 來源檔/工作表，便於追溯
    created_at   DATETIME2 DEFAULT SYSDATETIME(),
    CONSTRAINT FK_ci_type FOREIGN KEY (ci_type_id) REFERENCES cmdb.ci_type(ci_type_id)
);
GO
-- match_key 建索引，避免比對時同一物件被拆成兩筆
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_ci_match_key')
    CREATE INDEX IX_ci_match_key ON cmdb.ci(match_key);
GO

/* ---------- 3. 關係類型字典 ---------- */
IF OBJECT_ID(N'cmdb.rel_type', N'U') IS NULL
CREATE TABLE cmdb.rel_type (
    rel_type_id  INT IDENTITY(1,1) PRIMARY KEY,
    rel_code     NVARCHAR(50)  NOT NULL UNIQUE,   -- 例：RUNS_ON / HOSTED_ON / PART_OF / DEPENDS_ON / CONNECTED_TO
    rel_name     NVARCHAR(100) NOT NULL
);
GO

/* ---------- 4. 關係表（CMDB 的核心：東西之間怎麼連）---------- */
IF OBJECT_ID(N'cmdb.ci_relationship', N'U') IS NULL
CREATE TABLE cmdb.ci_relationship (
    rel_id        INT IDENTITY(1,1) PRIMARY KEY,
    parent_ci_id  INT NOT NULL,                   -- 上位/被依賴者（例：實體主機、叢集、系統）
    child_ci_id   INT NOT NULL,                   -- 下位/依賴者（例：VM、應用）
    rel_type_id   INT NULL,
    note          NVARCHAR(400) NULL,
    CONSTRAINT FK_rel_parent FOREIGN KEY (parent_ci_id) REFERENCES cmdb.ci(ci_id),
    CONSTRAINT FK_rel_child  FOREIGN KEY (child_ci_id)  REFERENCES cmdb.ci(ci_id),
    CONSTRAINT FK_rel_type   FOREIGN KEY (rel_type_id)  REFERENCES cmdb.rel_type(rel_type_id),
    CONSTRAINT UQ_rel UNIQUE (parent_ci_id, child_ci_id, rel_type_id)
);
GO

/* ---------- 5. 字典初始值 ---------- */
MERGE cmdb.ci_type AS t
USING (VALUES
  ('SERVER','實體伺服器'),('VM','虛擬機'),('CLUSTER','叢集'),
  ('STORAGE','儲存'),('NETWORK','網路設備'),('APP','應用系統'),
  ('SERVICE','服務'),('DB','資料庫'),('OTHER','其他')
) AS s(code,name) ON t.type_code = s.code
WHEN NOT MATCHED THEN INSERT(type_code,type_name) VALUES(s.code,s.name);

MERGE cmdb.rel_type AS t
USING (VALUES
  ('RUNS_ON','執行於'),('HOSTED_ON','託管於'),('PART_OF','隸屬於'),
  ('DEPENDS_ON','相依於'),('CONNECTED_TO','連接至'),('BACKUP_OF','備援於')
) AS s(code,name) ON t.rel_code = s.code
WHEN NOT MATCHED THEN INSERT(rel_code,rel_name) VALUES(s.code,s.name);
GO

/* ============================================================
   ↓↓↓ 依實際資料填入（範例，請把表名/欄名換成 analyze 報告的結果）↓↓↓

   -- 5-1 從某張清單表灌入 CI（用序號當比對鍵、去空白轉小寫）
   INSERT INTO cmdb.ci (ci_name, serial_no, ip_address, match_key, source_ref)
   SELECT DISTINCT [主機名稱], [序號], [IP],
          LOWER(REPLACE([序號],' ','')),           -- match_key：標準化
          '高公局雲端案-配置表_202604 3.xlsx/伺服器清單'
   FROM stg.[高公局雲端案_配置表_202604_3__伺服器清單] s
   WHERE NOT EXISTS (
       SELECT 1 FROM cmdb.ci c
       WHERE c.match_key = LOWER(REPLACE(s.[序號],' ',''))
   );

   -- 5-2 建立 VM 執行於實體主機的關係
   INSERT INTO cmdb.ci_relationship (parent_ci_id, child_ci_id, rel_type_id)
   SELECT host.ci_id, vm.ci_id, rt.rel_type_id
   FROM stg.[...vm清單...] v
   JOIN cmdb.ci vm   ON vm.match_key   = LOWER(REPLACE(v.[vm名稱],' ',''))
   JOIN cmdb.ci host ON host.ci_name   = v.[所屬實體主機]
   JOIN cmdb.rel_type rt ON rt.rel_code = 'RUNS_ON';
   ============================================================ */
