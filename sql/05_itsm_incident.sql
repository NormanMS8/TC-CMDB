/* ============================================================
   ChatCMDB — SOC 資安事件域（方案 A：另開正規化事件表）
   來源：E:\資安INC整理 的 SOC INC 工作流，由 load_soc_inc_chatcmdb.py 寫入。
   事件對回既有資產：三個 CIID 皆 FK → CMDB.CI（來源/目標/設備 sensor 各自解析）。
   本檔供 SSMS 檢視/建置；loader 亦內建等冪 DDL，兩者一致。
   ============================================================ */
USE [ChatCMDB];
GO

IF NOT EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'ITSM')
    EXEC('CREATE SCHEMA [ITSM]');
GO

/* ---------- 工單（INC）：一張通報一列 ---------- */
IF OBJECT_ID(N'ITSM.SecurityTicket', N'U') IS NULL
CREATE TABLE ITSM.SecurityTicket (
    TicketID          BIGINT IDENTITY(1,1) PRIMARY KEY,
    TicketNo          VARCHAR(40)   NOT NULL UNIQUE,   -- 來源INC
    Name              NVARCHAR(400) NULL,
    Period            VARCHAR(20)   NULL,
    EventCount        INT           NULL,
    FirstTime         VARCHAR(40)   NULL,
    LastTime          VARCHAR(40)   NULL,
    AttackerIPs       NVARCHAR(400) NULL,
    AttackerCountries NVARCHAR(200) NULL,
    TargetHosts       NVARCHAR(1000) NULL,
    TargetIPs         NVARCHAR(400) NULL,
    AffectedCIID      BIGINT        NULL,              -- 主要受影響資產
    Status            VARCHAR(40)   NULL,
    FixResult         NVARCHAR(1000) NULL,             -- 查修結果（P3 回填）
    DocxPath          NVARCHAR(500) NULL,              -- 通報單 docx 佐證
    CreatedAt         DATETIME2 DEFAULT SYSUTCDATETIME(),
    CONSTRAINT FK_SecTicket_CI FOREIGN KEY (AffectedCIID) REFERENCES CMDB.CI(CIID)
);
GO

/* ---------- 日誌列：WAF/防火牆/主機事件佐證，1 工單 : N 列 ---------- */
IF OBJECT_ID(N'ITSM.SecurityIncidentLog', N'U') IS NULL
CREATE TABLE ITSM.SecurityIncidentLog (
    LogID       BIGINT IDENTITY(1,1) PRIMARY KEY,
    TicketNo    VARCHAR(40)   NOT NULL,
    Period      VARCHAR(20)   NULL,
    EventTime   VARCHAR(40)   NULL,
    Title       NVARCHAR(400) NULL,
    Protocol    VARCHAR(40)   NULL,
    SourceName  NVARCHAR(200) NULL,
    SourceIP    VARCHAR(50)   NULL,
    SourceCIID  BIGINT        NULL,
    TargetName  NVARCHAR(200) NULL,
    TargetIP    VARCHAR(50)   NULL,
    TargetCIID  BIGINT        NULL,
    DeviceName  NVARCHAR(200) NULL,                    -- 偵測設備 (sensor)
    DeviceIP    VARCHAR(50)   NULL,
    DeviceCIID  BIGINT        NULL,
    Action      VARCHAR(50)   NULL,
    RequestURL  NVARCHAR(400) NULL,
    Severity    VARCHAR(20)   NULL,
    RowHash     CHAR(32)      NULL,
    CONSTRAINT FK_SecLog_Ticket FOREIGN KEY (TicketNo) REFERENCES ITSM.SecurityTicket(TicketNo),
    CONSTRAINT FK_SecLog_Src FOREIGN KEY (SourceCIID) REFERENCES CMDB.CI(CIID),
    CONSTRAINT FK_SecLog_Tgt FOREIGN KEY (TargetCIID) REFERENCES CMDB.CI(CIID),
    CONSTRAINT FK_SecLog_Dev FOREIGN KEY (DeviceCIID) REFERENCES CMDB.CI(CIID)
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'IX_SecLog_TicketNo')
    CREATE INDEX IX_SecLog_TicketNo ON ITSM.SecurityIncidentLog(TicketNo);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name=N'IX_SecLog_TargetCIID')
    CREATE INDEX IX_SecLog_TargetCIID ON ITSM.SecurityIncidentLog(TargetCIID);
GO
