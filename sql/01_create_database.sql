/* 建立 CMDB 資料庫與 schema。可在 SSMS 直接執行。 */
IF DB_ID(N'tccmdb') IS NULL
    CREATE DATABASE [tccmdb];
GO
USE [tccmdb];
GO
-- staging：原始匯入（每個工作表/CSV 一張表，程式自動建立）
IF NOT EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'stg')
    EXEC('CREATE SCHEMA [stg]');
GO
-- cmdb：正規化後的核心模型（給 SSMS 畫關聯圖用）
IF NOT EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'cmdb')
    EXEC('CREATE SCHEMA [cmdb]');
GO
