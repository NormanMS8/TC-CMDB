/* ============================================================
   在 build_cmdb_model.py 產生 cmdb.* 之後執行。
   為核心表加上 PRIMARY KEY / FOREIGN KEY，
   讓 SSMS「資料庫圖表」能自動畫出關聯線。
   （pandas to_sql 只建欄位不建鍵，故在此補上。）
   ============================================================ */
USE [tccmdb];
GO

/* ---- cmdb.ci 主鍵 ---- */
ALTER TABLE cmdb.ci ALTER COLUMN ci_id INT NOT NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.key_constraints WHERE name='PK_cmdb_ci')
    ALTER TABLE cmdb.ci ADD CONSTRAINT PK_cmdb_ci PRIMARY KEY (ci_id);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_ci_match_key')
    CREATE INDEX IX_ci_match_key ON cmdb.ci(match_key);
GO

/* ---- cmdb.ci_alias → ci ---- */
ALTER TABLE cmdb.ci_alias ALTER COLUMN ci_id INT NOT NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name='FK_alias_ci')
    ALTER TABLE cmdb.ci_alias ADD CONSTRAINT FK_alias_ci
        FOREIGN KEY (ci_id) REFERENCES cmdb.ci(ci_id);
GO

/* ---- cmdb.ci_relationship → ci (兩端) ---- */
ALTER TABLE cmdb.ci_relationship ALTER COLUMN parent_ci_id INT NOT NULL;
ALTER TABLE cmdb.ci_relationship ALTER COLUMN child_ci_id  INT NOT NULL;
GO
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name='FK_rel_parent')
    ALTER TABLE cmdb.ci_relationship ADD CONSTRAINT FK_rel_parent
        FOREIGN KEY (parent_ci_id) REFERENCES cmdb.ci(ci_id);
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name='FK_rel_child')
    ALTER TABLE cmdb.ci_relationship ADD CONSTRAINT FK_rel_child
        FOREIGN KEY (child_ci_id) REFERENCES cmdb.ci(ci_id);
GO

/* ---- cmdb.security_incident → ci (來源/目標，可為 NULL) ---- */
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name='FK_inc_source')
    ALTER TABLE cmdb.security_incident ADD CONSTRAINT FK_inc_source
        FOREIGN KEY (source_ci_id) REFERENCES cmdb.ci(ci_id);
IF NOT EXISTS (SELECT 1 FROM sys.foreign_keys WHERE name='FK_inc_target')
    ALTER TABLE cmdb.security_incident ADD CONSTRAINT FK_inc_target
        FOREIGN KEY (target_ci_id) REFERENCES cmdb.ci(ci_id);
GO

PRINT '完成：PK/FK 已建立，可在 SSMS 物件總管 > 資料庫圖表 新增圖表拉入 cmdb.* 檢視關聯。';
GO
