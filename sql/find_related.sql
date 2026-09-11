/* ============================================================
   dbo.usp_find_related
   以「值」為連結，在 stg.* 各表之間逐層擴展搜尋。
   例：給一個 IP，先找到含它的列 → 取出主機名稱等識別值
       → 再用這些識別值到所有表找 → 展開 1~2 層，
       一路帶出 OS / 管理IP / 用途 等重要欄位。

   連結欄（會被當成「往下一層」的鑰匙）：欄名含「主機 / host / IP」
   顯示欄：主機名稱、OS、管理IP、用途（依欄名樣式自動抓，抓不到為 NULL）

   用法：
     EXEC dbo.usp_find_related @seed = N'61.60.107.10';          -- 預設 2 層
     EXEC dbo.usp_find_related N'61.60.107.10', @max_layers = 3; -- 展 3 層
     EXEC dbo.usp_find_related N'61.60.107.10', @debug = 1;      -- 只印動態 SQL 不執行

   備註：
   - 只掃 stg schema（每張表都有 _source_file / _row_num 中繼欄，結果形狀才一致）。
   - 連結比對用子字串 LIKE（「全區.主機名稱」包含「台北主機名稱」即算命中）。
   - @min_token_len 擋掉太短的鑰匙，避免像 "a"、"01" 這種造成爆量。
   ============================================================ */
USE tccmdb;
GO
CREATE OR ALTER PROCEDURE dbo.usp_find_related
    @seed           NVARCHAR(200),
    @max_layers     INT  = 2,
    @min_token_len  INT  = 3,
    @debug          BIT  = 0
AS
BEGIN
    SET NOCOUNT ON;

    /* ---- 1. 蒐集 stg 所有字串欄位並分類 ---- */
    IF OBJECT_ID('tempdb..#cols') IS NOT NULL DROP TABLE #cols;
    SELECT
        c.object_id,
        s.name AS sch, t.name AS tbl, c.name AS col,
        is_meta   = CASE WHEN c.name LIKE '\_%' ESCAPE '\' THEN 1 ELSE 0 END,
        is_host   = CASE WHEN c.name LIKE N'%主機%' OR c.name LIKE N'%host%' THEN 1 ELSE 0 END,
        is_ip     = CASE WHEN c.name LIKE N'%IP%' THEN 1 ELSE 0 END,
        is_mgmtip = CASE WHEN c.name LIKE N'%管理%IP%' THEN 1 ELSE 0 END,
        is_os     = CASE WHEN c.name = N'OS' OR c.name LIKE N'%作業系統%' OR c.name LIKE N'%OS版本%' THEN 1 ELSE 0 END,
        is_use    = CASE WHEN c.name LIKE N'%用途%' OR c.name LIKE N'%說明%' OR c.name LIKE N'%功能%' OR c.name LIKE N'%備註%' THEN 1 ELSE 0 END
    INTO #cols
    FROM sys.columns c
    JOIN sys.tables  t  ON t.object_id = c.object_id
    JOIN sys.schemas s  ON s.schema_id = t.schema_id
    JOIN sys.types   ty ON ty.user_type_id = c.user_type_id
    WHERE s.name = 'stg'
      AND ty.name IN ('varchar','nvarchar','char','nchar','text','ntext')
      AND EXISTS (SELECT 1 FROM sys.columns m
                  WHERE m.object_id = t.object_id AND m.name = '_row_num');

    /* ---- 2. 每張表彙整：命中條件 + 各顯示欄的候選欄清單 ---- */
    IF OBJECT_ID('tempdb..#tab') IS NOT NULL DROP TABLE #tab;
    SELECT
        object_id, sch, tbl,
        anyPred  = STRING_AGG(CAST(CASE WHEN is_meta = 0
                     THEN 'CAST(t.'+QUOTENAME(col)+' AS NVARCHAR(MAX)) LIKE N''%''+f.token+N''%''' END
                     AS NVARCHAR(MAX)), ' OR '),
        hostList = STRING_AGG(CAST(CASE WHEN is_host = 1
                     THEN 'NULLIF(t.'+QUOTENAME(col)+',N'''')' END AS NVARCHAR(MAX)), ','),
        osList   = STRING_AGG(CAST(CASE WHEN is_os = 1
                     THEN 'NULLIF(t.'+QUOTENAME(col)+',N'''')' END AS NVARCHAR(MAX)), ','),
        mipList  = STRING_AGG(CAST(CASE WHEN is_mgmtip = 1
                     THEN 'NULLIF(t.'+QUOTENAME(col)+',N'''')' END AS NVARCHAR(MAX)), ','),
        useList  = STRING_AGG(CAST(CASE WHEN is_use = 1
                     THEN 'NULLIF(t.'+QUOTENAME(col)+',N'''')' END AS NVARCHAR(MAX)), ',')
    INTO #tab
    FROM #cols
    GROUP BY object_id, sch, tbl;

    /* ---- 3. 組「掃描（顯示）」動態 SQL：一張表一段，UNION ALL 串起 ---- */
    DECLARE @null NVARCHAR(30) = 'CAST(NULL AS NVARCHAR(MAX))';
    DECLARE @scanSQL NVARCHAR(MAX) = N'';
    SELECT @scanSQL = STRING_AGG(CAST(
        'SELECT @lyr, N'''+ REPLACE(sch+'.'+tbl,'''','''''') +''', f.token, '
        + CASE WHEN hostList IS NULL THEN @null ELSE 'COALESCE('+hostList+','+@null+')' END + ', '
        + CASE WHEN osList   IS NULL THEN @null ELSE 'COALESCE('+osList  +','+@null+')' END + ', '
        + CASE WHEN mipList  IS NULL THEN @null ELSE 'COALESCE('+mipList +','+@null+')' END + ', '
        + CASE WHEN useList  IS NULL THEN @null ELSE 'COALESCE('+useList +','+@null+')' END + ', '
        + 'CAST(t.[_source_file] AS NVARCHAR(400)), CAST(t.[_source_sheet] AS NVARCHAR(200)), CAST(t.[_row_num] AS NVARCHAR(50)) '
        + 'FROM '+QUOTENAME(sch)+'.'+QUOTENAME(tbl)+' t CROSS JOIN #frontier f WHERE ('+anyPred+')'
        AS NVARCHAR(MAX)), CHAR(10)+'UNION ALL'+CHAR(10))
    FROM #tab WHERE anyPred IS NOT NULL;

    /* ---- 4. 組「收集鑰匙」動態 SQL：把命中列裡的 主機/IP 值撈出當下一層 ---- */
    DECLARE @harvestSQL NVARCHAR(MAX) = N'';
    SELECT @harvestSQL = STRING_AGG(CAST(
        'SELECT DISTINCT CAST(t.'+QUOTENAME(c.col)+' AS NVARCHAR(200)) '
        + 'FROM '+QUOTENAME(c.sch)+'.'+QUOTENAME(c.tbl)+' t CROSS JOIN #frontier f '
        + 'WHERE t.'+QUOTENAME(c.col)+' <> N'''' AND ('+tb.anyPred+')'
        AS NVARCHAR(MAX)), CHAR(10)+'UNION ALL'+CHAR(10))
    FROM #cols c
    JOIN #tab  tb ON tb.object_id = c.object_id
    WHERE c.is_meta = 0 AND (c.is_host = 1 OR c.is_ip = 1) AND tb.anyPred IS NOT NULL;

    IF @debug = 1
    BEGIN
        PRINT '===== SCAN SQL =====';   PRINT LEFT(@scanSQL, 4000);
        PRINT '===== HARVEST SQL ====='; PRINT LEFT(@harvestSQL, 4000);
        RETURN;
    END

    /* ---- 5. 逐層 BFS ---- */
    IF OBJECT_ID('tempdb..#frontier') IS NOT NULL DROP TABLE #frontier;
    IF OBJECT_ID('tempdb..#seen')     IS NOT NULL DROP TABLE #seen;
    IF OBJECT_ID('tempdb..#cand')     IS NOT NULL DROP TABLE #cand;
    IF OBJECT_ID('tempdb..#hits')     IS NOT NULL DROP TABLE #hits;
    CREATE TABLE #frontier (token NVARCHAR(200));
    CREATE TABLE #seen     (token NVARCHAR(200) PRIMARY KEY);
    CREATE TABLE #cand     (token NVARCHAR(200));
    CREATE TABLE #hits (
        layer INT, 表名 NVARCHAR(300), 命中值 NVARCHAR(200),
        主機名稱 NVARCHAR(MAX), OS NVARCHAR(MAX), 管理IP NVARCHAR(MAX), 用途 NVARCHAR(MAX),
        來源檔 NVARCHAR(400), 工作表 NVARCHAR(200), 列號 NVARCHAR(50)
    );

    INSERT INTO #frontier(token) VALUES (@seed);
    INSERT INTO #seen(token)     VALUES (@seed);

    DECLARE @layer INT = 1;
    WHILE @layer <= @max_layers AND EXISTS (SELECT 1 FROM #frontier)
    BEGIN
        -- 5a. 掃描：把這一層命中的列（含顯示欄）寫入 #hits
        INSERT INTO #hits (layer,表名,命中值,主機名稱,OS,管理IP,用途,來源檔,工作表,列號)
        EXEC sp_executesql @scanSQL, N'@lyr INT', @lyr = @layer;

        -- 5b. 收集鑰匙：命中列裡的主機/IP 值 → #cand
        DELETE FROM #cand;
        IF @harvestSQL IS NOT NULL
            INSERT INTO #cand(token) EXEC sp_executesql @harvestSQL;

        -- 5c. 算出還沒展開過、且夠長的新鑰匙，推進下一層
        TRUNCATE TABLE #frontier;
        INSERT INTO #frontier(token)
        SELECT DISTINCT LTRIM(RTRIM(token))
        FROM #cand
        WHERE token IS NOT NULL
          AND LEN(LTRIM(RTRIM(token))) >= @min_token_len
          AND LTRIM(RTRIM(token)) NOT IN (SELECT token FROM #seen);

        INSERT INTO #seen(token)
        SELECT token FROM #frontier
        WHERE token NOT IN (SELECT token FROM #seen);

        SET @layer += 1;
    END

    /* ---- 6. 輸出 ---- */
    SELECT DISTINCT layer AS 層, 表名, 命中值, 主機名稱, OS, 管理IP, 用途, 來源檔, 工作表, 列號
    FROM #hits
    ORDER BY 層, 表名, 列號;
END
GO
