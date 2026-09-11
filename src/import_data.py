"""把 data_dir 內的每個 Excel 工作表與每個 CSV 各建立一張資料表，匯入 MSSQL。

每一張匯入的資料表都放在 staging schema（預設 stg），並額外加上：
  _source_file   來源檔名
  _source_sheet  來源工作表（CSV 為空）
  _row_num       原始列號（保留順序，利於除錯與追溯）
  _imported_at   匯入時間

用法：
  python src/import_data.py            # 匯入 data_dir 內所有檔案
  python src/import_data.py --dir "E:/其他資料夾"
  python src/import_data.py --only "配置表"   # 只匯入檔名含關鍵字者
"""
from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path

import pandas as pd

from db import (
    ensure_database,
    ensure_schema,
    get_engine,
    load_conf,
    sanitize_identifier,
)

CSV_ENCODINGS = ["utf-8-sig", "utf-8", "cp950", "big5", "gb18030", "latin1"]


def read_csv_smart(path: Path) -> pd.DataFrame:
    """依序嘗試常見編碼讀取 CSV（台灣資料常見 Big5/CP950）。"""
    last_err = None
    for enc in CSV_ENCODINGS:
        try:
            df = pd.read_csv(path, encoding=enc, dtype=str, keep_default_na=False)
            print(f"  [csv] {path.name} 使用編碼 {enc}")
            return df
        except (UnicodeDecodeError, pd.errors.ParserError) as e:
            last_err = e
    raise RuntimeError(f"無法讀取 {path.name}，最後錯誤：{last_err}")


def clean_frame(df: pd.DataFrame) -> pd.DataFrame:
    """欄名淨化 + 去除完全空白列 + 全部以字串保存（staging 階段不做型別轉換）。"""
    # 處理無名/重複欄名
    new_cols, seen = [], {}
    for i, c in enumerate(df.columns):
        name = sanitize_identifier(c if str(c).strip() else f"col_{i+1}")
        if name in seen:
            seen[name] += 1
            name = f"{name}_{seen[name]}"
        else:
            seen[name] = 0
        new_cols.append(name)
    df.columns = new_cols
    df = df.astype(str)
    # 把 pandas 的 'nan' 字面值轉為空字串
    df = df.replace({"nan": "", "NaT": "", "None": ""})
    # 移除整列皆空的資料列
    df = df[~(df.apply(lambda r: all(str(v).strip() == "" for v in r), axis=1))]
    return df.reset_index(drop=True)


def add_metadata(df: pd.DataFrame, source_file: str, source_sheet: str) -> pd.DataFrame:
    df = df.copy()
    df.insert(0, "_source_file", source_file)
    df.insert(1, "_source_sheet", source_sheet)
    df.insert(2, "_row_num", range(1, len(df) + 1))
    df["_imported_at"] = dt.datetime.now().isoformat(timespec="seconds")
    return df


def table_name_for(source_file: str, sheet: str | None) -> str:
    base = sanitize_identifier(Path(source_file).stem, maxlen=60)
    if sheet:
        return sanitize_identifier(f"{base}__{sheet}", maxlen=120)
    return base


def load_frame_to_db(engine, schema, table, df):
    # 注意：engine 已開 fast_executemany=True，用預設 executemany（每列一組參數）即可高速批次。
    # 不可用 method="multi"（它把多列併成單一 INSERT，參數數會超過 SQL Server 單語句 2100 上限）。
    df.to_sql(
        table,
        engine,
        schema=schema,
        if_exists="replace",   # 重跑會覆蓋，方便反覆匯入
        index=False,
        chunksize=1000,
    )
    print(f"  -> [{schema}].[{table}]  {len(df)} 列, {len(df.columns)} 欄")


def iter_sources(data_dir: Path, only: str | None):
    for p in sorted(data_dir.iterdir()):
        if p.name.startswith("~$") or p.name.startswith("."):
            continue
        if only and only not in p.name:
            continue
        if p.suffix.lower() in (".xlsx", ".xls"):
            yield ("excel", p)
        elif p.suffix.lower() == ".csv":
            yield ("csv", p)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="資料夾路徑（預設取 db_conf.json 的 data_dir）")
    ap.add_argument("--only", help="只處理檔名含此關鍵字的檔案")
    args = ap.parse_args()

    conf = load_conf()
    data_dir = Path(args.dir or conf["data_dir"])
    schema = conf["staging_schema"]
    if not data_dir.exists():
        raise SystemExit(f"找不到資料夾：{data_dir}")

    ensure_database(conf)
    engine = get_engine()
    ensure_schema(engine, schema)

    manifest = []  # 記錄匯入清單，之後寫入 stg._import_manifest
    for kind, path in iter_sources(data_dir, args.only):
        print(f"[{kind}] {path.name}")
        if kind == "excel":
            xls = pd.read_excel(path, sheet_name=None, dtype=str, header=0)
            for sheet, df in xls.items():
                if df is None or df.empty:
                    print(f"  (略過空工作表 {sheet})")
                    continue
                df = clean_frame(df)
                if df.empty:
                    continue
                df = add_metadata(df, path.name, sheet)
                table = table_name_for(path.name, sheet)
                load_frame_to_db(engine, schema, table, df)
                manifest.append((path.name, sheet, table, len(df), len(df.columns)))
        else:
            df = read_csv_smart(path)
            df = clean_frame(df)
            if df.empty:
                print("  (空 CSV，略過)")
                continue
            df = add_metadata(df, path.name, "")
            table = table_name_for(path.name, None)
            load_frame_to_db(engine, schema, table, df)
            manifest.append((path.name, "", table, len(df), len(df.columns)))

    if manifest:
        mdf = pd.DataFrame(
            manifest,
            columns=["source_file", "source_sheet", "table_name", "rows", "cols"],
        )
        mdf["imported_at"] = dt.datetime.now().isoformat(timespec="seconds")
        mdf.to_sql("_import_manifest", engine, schema=schema,
                   if_exists="replace", index=False)
        print(f"\n完成！共匯入 {len(manifest)} 張表，清單見 [{schema}].[_import_manifest]")
    else:
        print("沒有找到可匯入的檔案。")
    engine.dispose()


if __name__ == "__main__":
    main()
