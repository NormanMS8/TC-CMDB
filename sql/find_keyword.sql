/* ============================================================
   find_keyword.sql
   把「目前資料庫」所有表的所有文字欄位都掃一遍，找出含關鍵字的地方。
   例：查 CMDB 裡有沒有 Fortinet 設備 → @kw = N'forti'

   用法（SSMS）：
     1. 上方下拉選單切到要查的庫（tccmdb / ChatCMDB 都可以，不綁庫）
     2. 改下面的 @kw，按 F5
     3. 第 1 個結果：哪張表、哪個欄位、命中幾筆（總覽）
        第 2 個結果起：@show_rows = 1 時，逐表列出命中的列（每表最多 @top_n 筆）

   備註：
   - 比對用 LIKE N'%關鍵字%'，不分大小寫（依庫的預設定序）。
   - 掃全部 schema（stg / cmdb / CMDB / ITSM …），大表多時會跑一陣子。
   - 想查型號/序號，可換成 N'FG1K'、N'FGT' 等；多個關鍵字請分次跑。
   ============================================================ */
SET NOCOUNT ON;

DECLARE @kw        NVARCHAR(200) = N'forti';  -- ← 關鍵字
DECLARE @show_rows BIT           = 1;         -- 1 = 另外列出命中的列
DECLARE @top_n     INT           = 50;        -- 每張表最多列幾筆

DECLARE @pattern NVARCHAR(210) = N'%' + @kw + N'%';

IF OBJECT_ID('tempdb..#hits') IS NOT NULL DROP TABLE #hits;
CREATE TABLE #hits (
    schema_name SYSNAME,
    table_name  SYSNAME,
    column_name SYSNAME,
    hit_count   INT
);

/* ---------- 1) 逐欄計數 ---------- */
DECLARE @s SYSNAME, @t SYSNAME, @c SYSNAME, @sql NVARCHAR(MAX);

DECLARE col_cur CURSOR LOCAL FAST_FORWARD FOR
    SELECT s.name, t.name, c.name
    FROM sys.columns c
    JOIN sys.tables  t  ON t.object_id = c.object_id
    JOIN sys.schemas s  ON s.schema_id = t.schema_id
    JOIN sys.types   ty ON ty.user_type_id = c.user_type_id
    WHERE ty.name IN (N'nvarchar', N'varchar', N'nchar', N'char', N'ntext', N'text')
    ORDER BY s.name, t.name, c.column_id;

OPEN col_cur;
FETCH NEXT FROM col_cur INTO @s, @t, @c;
WHILE @@FETCH_STATUS = 0
BEGIN
    SET @sql = N'INSERT INTO #hits SELECT @s, @t, @c, COUNT(*) FROM '
             + QUOTENAME(@s) + N'.' + QUOTENAME(@t)
             + N' WHERE ' + QUOTENAME(@c) + N' LIKE @p HAVING COUNT(*) > 0;';
    BEGIN TRY
        EXEC sp_executesql @sql,
             N'@s SYSNAME, @t SYSNAME, @c SYSNAME, @p NVARCHAR(210)',
             @s, @t, @c, @pattern;
    END TRY
    BEGIN CATCH
        PRINT N'略過 ' + @s + N'.' + @t + N'.' + @c + N'：' + ERROR_MESSAGE();
    END CATCH;
    FETCH NEXT FROM col_cur INTO @s, @t, @c;
END
CLOSE col_cur;
DEALLOCATE col_cur;

/* 總覽：哪張表、哪個欄位、幾筆 */
SELECT DB_NAME() AS db, schema_name, table_name, column_name, hit_count
FROM #hits
ORDER BY schema_name, table_name, hit_count DESC;

/* ---------- 2) 逐表列出命中的列 ---------- */
IF @show_rows = 1
BEGIN
    DECLARE @where NVARCHAR(MAX);

    DECLARE tbl_cur CURSOR LOCAL FAST_FORWARD FOR
        SELECT DISTINCT schema_name, table_name FROM #hits ORDER BY schema_name, table_name;

    OPEN tbl_cur;
    FETCH NEXT FROM tbl_cur INTO @s, @t;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        -- 只要該表任一命中欄位含關鍵字就列出（一列只出現一次）
        SELECT @where = STRING_AGG(CAST(QUOTENAME(column_name) + N' LIKE @p' AS NVARCHAR(MAX)), N' OR ')
        FROM #hits WHERE schema_name = @s AND table_name = @t;

        SET @sql = N'SELECT TOP (@n) N''' + REPLACE(@s + N'.' + @t, N'''', N'''''')
                 + N''' AS _found_in, * FROM ' + QUOTENAME(@s) + N'.' + QUOTENAME(@t)
                 + N' WHERE ' + @where + N';';
        EXEC sp_executesql @sql, N'@p NVARCHAR(210), @n INT', @pattern, @top_n;

        FETCH NEXT FROM tbl_cur INTO @s, @t;
    END
    CLOSE tbl_cur;
    DEALLOCATE tbl_cur;
END
