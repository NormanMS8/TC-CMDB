"""一鍵把兩份外部系統清單「清掉重灌」到兩個資料庫，方便比對兩庫的適用性。

兩份來源（其他系統提供、日後持續提供）：
  電腦資產(YYYYMMDD).xlsx      神網端點盤點
  ArProHostInfo_YYYYMMDD.xlsx  ARP/交換器探索

各自以「兩庫的原生模型」載入，兩邊都能看到同一批資料：
  ChatCMDB（類別繼承式，重）：兩者→具型別 CI（+Asset）；以各自 DataSource 為界，--reset 可清掉重灌
  TCCMDB（host-match 骨幹，輕）：兩者→以 ci_id 掛接的來源表（pc_asset / arp_discovery），replace 覆蓋

執行順序：
  1) import_data.py            兩檔進 stg.*（原始底稿）
  2) load_pcasset_tccmdb.py    電腦資產 → cmdb.pc_asset（對回既有 cmdb.ci）
  3) load_arpinfo.py           ArProHostInfo → cmdb.arp_discovery（對回既有 cmdb.ci）
  4) load_pcasset_chatcmdb.py  電腦資產 → ChatCMDB（--apply [--reset]）
  5) load_arpinfo_chatcmdb.py  ArProHostInfo → ChatCMDB（--apply [--reset]）

註：TCCMDB 的來源表只「對回」既有 cmdb.ci 骨幹，不需重建骨幹。
    骨幹在跑過 sql/04_add_constraints.sql 建 FK 後便無法用 build_cmdb_model.py 直接
    覆蓋（DROP TABLE 會被 FK 擋下），故預設不重建；真要重建請自行先卸 FK 再加
    --rebuild-spine。

用法：
  python src/reload_feeds.py                 # 完整清掉重灌（ChatCMDB 會先 --reset）
  python src/reload_feeds.py --no-reset      # 增量（ChatCMDB 只補未載入者）
  python src/reload_feeds.py --rebuild-spine # 另外先重建 cmdb.* 骨幹（需先無 FK）
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent
PY = sys.executable

PCASSET = "電腦資產(20260910).xlsx"
ARPINFO = "ArProHostInfo_20260909141921.xlsx"


def run(title: str, *cmd: str) -> None:
    print("\n" + "=" * 72)
    print(f">>> {title}")
    print("    " + " ".join(cmd))
    print("=" * 72)
    res = subprocess.run([PY, *cmd], cwd=str(SRC.parent))
    if res.returncode != 0:
        raise SystemExit(f"步驟失敗（return code {res.returncode}）：{title}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-reset", action="store_true",
                    help="ChatCMDB 不先清空，改成增量補寫（預設會 --reset 清掉重灌）")
    ap.add_argument("--rebuild-spine", action="store_true",
                    help="另外先重建 cmdb.* 骨幹（需先卸除 FK，否則 DROP TABLE 會失敗）")
    ap.add_argument("--skip-staging", action="store_true",
                    help="略過 import_data.py（不重灌 stg.*）")
    args = ap.parse_args()
    reset = [] if args.no_reset else ["--reset"]

    if not args.skip_staging:
        run("1) 匯入 staging：電腦資產", str(SRC / "import_data.py"), "--only", "電腦資產")
        run("1) 匯入 staging：ArProHostInfo", str(SRC / "import_data.py"), "--only", "ArProHostInfo")

    if args.rebuild_spine:
        run("(選) 重建 TCCMDB 骨幹 cmdb.*", str(SRC / "build_cmdb_model.py"))

    run("2) 電腦資產 → TCCMDB cmdb.pc_asset",
        str(SRC / "load_pcasset_tccmdb.py"), "--file", PCASSET)
    run("3) ArProHostInfo → TCCMDB cmdb.arp_discovery",
        str(SRC / "load_arpinfo.py"), "--file", ARPINFO)

    run("4) 電腦資產 → ChatCMDB",
        str(SRC / "load_pcasset_chatcmdb.py"), "--apply", *reset, "--file", PCASSET)
    run("5) ArProHostInfo → ChatCMDB",
        str(SRC / "load_arpinfo_chatcmdb.py"), "--apply", *reset, "--file", ARPINFO)

    print("\n" + "=" * 72)
    print("全部完成：兩份清單已載入兩個資料庫。")
    print("  TCCMDB：cmdb.pc_asset、cmdb.arp_discovery（另 stg.* 原始底稿）")
    print("  ChatCMDB：DataSource PCASSET_XLSX、ARPHOST_XLSX（具型別 CI + Asset）")
    print("=" * 72)


if __name__ == "__main__":
    main()
