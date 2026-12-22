# 資安 INC（SOC 事件）整合規劃

> 對象：`E:\資安INC整理`（SOC 事件通報／判斷／回報的完整工作流）。
> 目標：把 SOC 事件**一份來源、兩庫都進、各以原生模型表示**（延續外部清單雙庫並進的做法，見
> [兩庫比較_外部清單匯入.md](兩庫比較_外部清單匯入.md)），並用既有 `hostmatch.norm_host()`
> 把事件對回兩庫的 CI，形成「資產＋事件＋處置」的稽核底稿。
> 本規劃採 **方案 A**：ChatCMDB 另開正規化事件表（非只補資產），使雙庫能真正對比「同一批 SOC 事件，重模型 vs 輕模型」。

---

## 一、資料清點（依本機實跑）

`E:\資安INC整理` 按民國通報週期分資料夾（115 年＝2026），本機現有 **1150327 ～ 1150907** 共 8 期，
另有 `2判斷` / `3回報` / `TCloud-SOC` 三個處理工作區。

| 層級 | 檔案 | 內容 | 規模（實跑） |
|---|---|---|---|
| **A. 原始日誌** | 各期 `merged_incidents.csv` | WAF/防火牆/主機連線佐證列，欄位＝CMDB 現用的 SecurityIncidents 格式，**多 `來源INC`＋`查修結果預判`** | 單期 2.0萬～35.8萬列 |
| **B. 工單（INC）** | `INC*_attachment/INC*.csv` + `.docx` 通報單 | 每張工單的佐證記錄＋警訊通報文件 | **862** 個附件夾、**1078** 份 docx |
| **C. 判斷/回報結論** | `TCloud-SOC/keyword_rules.csv`、`3回報/inc_override.csv`、`SOC通報彙整表_..._已填處理結果.xlsx`、`*已填查修結果.xlsx` | 規則＋人工查修結論、處理狀態 | 631 INC/期（樣本期）|

**要點**
- 一張 INC 工單對應多列日誌（樣本期：20,893 列 ↔ 631 張 INC）。→ 需建「工單 1：N 日誌列」兩層。
- `回報` 子夾多為前一版**複本**（列數相同）。→ loader 以 `來源INC + 列雜湊` 去重，跨期只留一份。
- 日誌三實體要**分開對**（延續既有教訓）：`來源主機`、`目標主機`、`設備主機`是不同東西，
  `設備主機`多為偵測設備 / SOC sensor（如 `CLNO-LTM01`），不可當目標備援去對，否則大量事件誤接到 sensor。

---

## 二、雙庫對應（方案 A）

兩庫都用**標準化主機名／IP → CI** 這條路（`norm_host()`），來源標記皆為 `SOC_INC`，可重跑不重複。

### TCCMDB（輕、host-match）— 沿用既有骨幹
| 物件 | 表 | 說明 |
|---|---|---|
| 工單 | `cmdb.security_ticket`（新增） | `inc_no`(商業鍵)、`name`、`period`、`target_ci_id`、`status`、`fix_result`、`sample_docx` |
| 日誌列 | `cmdb.security_incident`（既有，擴充） | 新增 `ticket_id` FK → 工單；`source/target/device_ci_id` 各自對回 `cmdb.ci`（不動既有邏輯）|
| 接回資產 | `cmdb.ci` / `cmdb.ci_alias`（既有） | 對不到者：我方標 `DISCOVERED`（進待盤點）、境外標 `EXTERNAL`（不列資產）|
| 待盤點 | `cmdb.unmatched_host` + `docs/待盤點清單.csv`（既有）| 由 326 列樣本升級為**全量**事件牽出的孤兒 |

### ChatCMDB（重、類別繼承）— 新增正規化事件域
沿用 `load_chatcmdb.py` 慣例：`ExternalID`＝標準化主機名、`CMDB.DataSource='SOC_INC'`、寫 `CMDB.CIDataSource`。

| 物件 | 表（新增於 `ITSM` schema） | 對應 |
|---|---|---|
| 工單 | `ITSM.SecurityTicket` | `TicketNo`、`Name`、`Period`、`Status`、`FixResult`、`AffectedCIID` FK → `CMDB.CI` |
| 日誌列 | `ITSM.SecurityIncidentLog` | `TicketID` FK → 工單；`SourceCIID/TargetCIID/DeviceCIID` FK → `CMDB.CI` |
| 接回資產 | `CMDB.CI`（既有）| 對不到的我方主機→補建 `CMDB.CI`＋DataSource 標記；外部 IP→標 `EXTERNAL` |

> 兩庫同一份 loader 輸入、同一套 `norm_host()`，差別只在寫入層，確保比較公平。

---

## 三、匯入分階段

| 階段 | 動作 | 產出 |
|---|---|---|
| **P0 清點** | `analyze_folder.py --dir "E:\資安INC整理"` 確認欄位/INC 覆蓋率/跨期重複 | 分析報告 |
| **P1 事件進 staging** | 新 loader 讀各期 `merged_incidents.csv`，去重後匯入 `stg.security_incident_full`（含 `來源INC`）| staging 全量 |
| **P2 建模＋接回 CI** | 兩庫各建工單表＋日誌表，三實體對回 CI，補待盤點/EXTERNAL | `security_ticket` / `ITSM.SecurityTicket` |
| **P3 結論回填** | 讀 `inc_override.csv`＋`SOC彙整表_已填*.xlsx`＋`keyword_rules.csv`，UPDATE 工單 `status/fix_result` | 治理閉環 |
| **P4 稽核視圖** | `sql/find_firewall_gaps.sql`（事件流 vs `防火牆規則清單_中央雲.csv`）＋ CI 風險排名 | 稽核 SQL |

**docx 通報單**先不解析內文，只在工單表留 `sample_docx` 路徑當佐證連結。

---

## 四、loader 對應（沿用現有架構）

| 新檔 | 類比現有 | 職責 |
|---|---|---|
| `src/load_soc_inc_tccmdb.py` | `load_pcasset_tccmdb.py` | 事件→TCCMDB（工單＋日誌＋接回 `cmdb.ci`）|
| `src/load_soc_inc_chatcmdb.py` | `load_chatcmdb.py` | 事件→ChatCMDB（`ITSM.*`＋接回 `CMDB.CI`）|
| `sql/05_itsm_incident.sql` | `03_cmdb_core.sql` | ChatCMDB `ITSM` schema 建表＋FK |
| 共用 | `hostmatch.norm_host()`（既有）| 主機名/IP 標準化，兩庫一致 |

皆採 `--apply` 前先 dry-run（同 `load_chatcmdb.py` 慣例），可重跑不重複。

---

## 五、整合價值（依效益）

1. **CI 風險評分**：哪台 CI 背最多 INC／被打最多次 → 畫進 SSMS 關聯圖。
2. **待盤點全量化**：事件牽出但清單未收的主機，全量補進 `docs/待盤點清單.csv`。
3. **防火牆稽核**：事件 `攻擊者IP→目標IP:埠` vs 防火牆規則 → 找「被攻擊仍放行」的破口與殭屍規則（CMDB＋SOC 才做得到）。
4. **治理閉環**：把人工/規則的查修結論併入工單，資產帳升級為「資產＋事件＋處置」底稿。
5. **雙庫對比**：同一批事件在重/輕模型下的查詢與畫圖體驗，延續外部清單的比較目的。
6. **攻擊者情資**：`攻擊者位址`＋國別 → 外部 IOC／慣犯清單（標 `EXTERNAL`）。

---

## 六、待確認

- **ChatCMDB `ITSM` schema 命名**：用 `ITSM.SecurityTicket/SecurityIncidentLog` 可否？或貴庫已有既定事件表命名慣例？
- **匯入範圍**：先做 P1–P3（事件接回＋結論回填），P4 防火牆稽核第二批；或一次到位？
- **期間**：先全 8 期一次匯入，或先單期（如 1150818-1150907）驗證 loader 再全量？

---

## 七、執行結果（實跑，2026-09-11）

已完成 **P0–P2** 並雙庫入庫（方案 A）。本機實有 6 個週期含 `merged_incidents.csv`
（1150518 / 1150603 兩期僅有 zip、未解出事件檔）。

**實作修正（依實際 schema 調整，仍守規劃精神）**
- 事件另立 `cmdb.soc_ticket` / `cmdb.soc_inc_log`（TCCMDB）與 `ITSM.SecurityTicket` /
  `ITSM.SecurityIncidentLog`（ChatCMDB），**不覆蓋** `build_cmdb_model.py` 產生、且每次重建、
  `ci_id` 會位移的 `cmdb.security_incident`。比對一律以**穩定的 match_key / IP 別名**對回 CI。
- `merged_incidents.csv` 是 ArcSight 事件版面（`攻擊者位址/目標位址/設備位址`），與早期
  SecurityIncidents 版面（`來源/目標主機IP`）不同，故走獨立 loader，共用 `hostmatch`。

**數字**

| 指標 | 值 |
|---|---|
| 週期 / 去重後日誌列 | 6 期 / **85,533** 列（原始 107,371 → 去重）|
| 工單（INC）| **862** 張（正好對上 862 個 `INC*_attachment`）|
| TCCMDB 目標對回 CI | **81,814 / 85,533 列（95.6%）** |
| 未匹配 | DISCOVERED 14（待盤點）、EXTERNAL 288（外部攻擊者）|
| ChatCMDB 新建 DISCOVERED CI | 26（清單未收、事件牽出）|

**雙庫對比（同一批事件，模型差異）**

| 被攻擊 TOP（tickets） | TCCMDB | ChatCMDB |
|---|---|---|
| 榜首 | `61.60.107.23`（373）| `TDIAPNO-GitSvr`（32）|
| 特徵 | 解析出對外 VIP → 凸顯 **WAF/對外服務洪水** | 無 VIP 盤點 → 凸顯 **具名內網主機事件**（登入失敗/主機日誌）|
| 共同訊號 | `TDIAPNO-GitSvr`(32)、內網 AD/DNS 皆現身 | 同 |

→ 結論：兩庫互補。TCCMDB 因帶 VIP 的 IP 別名，能接住對外服務攻擊；ChatCMDB 以主機身分為軸，
凸顯內網主機層事件。**VIP 應補進兩庫的正式資產清單**（見待盤點）。

**產物**
- 表：`cmdb.soc_ticket` / `cmdb.soc_inc_log` / `cmdb.soc_unmatched`；`ITSM.SecurityTicket` / `ITSM.SecurityIncidentLog`
- 程式：`src/soc_inc.py`（共用解析）、`src/load_soc_inc_tccmdb.py`、`src/load_soc_inc_chatcmdb.py`、`sql/05_itsm_incident.sql`
- 清單：`docs/待盤點清單_SOC.csv`（DISCOVERED）

**尚未做（下一批）**
- **P4 防火牆稽核**：事件 `攻擊者IP→目標IP:埠` vs `防火牆規則清單_中央雲.csv`，找「被攻擊仍放行」的破口。
- **PK/FK 收尾**：ChatCMDB 已建 FK；TCCMDB 的 `soc_inc_log.*_ci_id → cmdb.ci` 待補（`cmdb.ci` 每次重建，
  建議在 `build_cmdb_model` 之後統一補 FK）。

---

## 八、查修結果回填與歷史回覆沿用（實跑，2026-12-22）

完成 **P3 查修結果回填**，並建立「歷史回覆沿用」機制，解決**跨期回覆不一致、人工已澄清卻又觸發新 INC** 的問題。

### 8.1 P3 入庫（答覆庫）
- `src/load_soc_answers.py`：讀 `SOC通報彙整表/` 的已填 xlsx，每 INC 取最終答覆（human > machine > pending，同階新檔優先），
  寫 `cmdb.soc_answer` 與 `ITSM.SecurityAnswer`（PK `inc_no`），並回填 `cmdb.soc_ticket.fix_result/fix_kind`；
  預設 dry-run，`--apply` 才寫庫；同步輸出 `docs/soc_answers_kb.csv`。
- 實跑：`cmdb.soc_answer` **1838** 列（human 893 / machine 864 / pending 2 / noise 79；pentest 345）；
  `soc_ticket.fix_result` 回填 **862**；`ITSM.SecurityAnswer` **1838**。（原本 `soc_ticket` 只有 `predict`，人工結論未入庫。）

### 8.2 歷史回覆沿用（fill 腳本，隨各期攜帶）
程式：`fill_query_result_v1.3.py` + `soc_answers.py` + `answer_category.csv`（三件一起複製到新期資料夾）。
只沿用**人工自訂／被修改過**的答覆（kind=human），命中填「`歷史回覆:<原文>`」(琥珀底)供複核。

**答覆四類**（存 `docs/answer_category.csv`，83 種人工答覆，可人工編修調整分類；新答覆以關鍵字預設）：

| 類別 | 範例 | 沿用規則 |
|---|---|---|
| 人為行為 | 忘記密碼、工程師登入測試、管理權限授予、正常操作/安裝 | **不沿用**，走自動判斷；有同『來源IP+帳號』前例時，於自動詢問後附歷史佐證 |
| A 來源綁定 | 納入/加入黑名單、封鎖特定惡意來源IP | 須『來源IP 且 目標IP』皆相符 |
| B 滲透 | 資安檢測、滲透測試、TDIAP | 須『來源IP 且 目標IP』皆相符 |
| C 目標防護 | 前後端分離、白名單放行、境外IP已擋、WAF已阻無影響 | 可跨來源，依目標主機沿用 |

**比對順序**：
1. `(來源IP, 目標IP)` 配對命中 → 同摘要 > 摘要子字串 > 該配對最常見（A/B/C 皆可）。
2. 無配對 → C 類：同 `(目標IP, 事件摘要)` 跨來源沿用。
3. 仍無 → **C 類「目標IP 分類」**：套該目標主機歷史最常見之 C 類處置。
   來源分散的「單一目標主機短時間內觸發大量WAF事件」因此**依目標主機歸類，每台 VIP 答覆一致**。

**優先序**：`inc_override 自訂` > `歷史回覆` > `自動判斷(WAF/登入)` > 標記未找到。

### 8.3 登入佐證（人為行為）
登入詢問類（`詢問帳號是否為服務所使用／是否為人為登入／是否為使用者登入錯誤`）不沿用歷史，
但由各期 `merged_incidents.csv` 建 `(來源IP, 帳號)` 歷史索引，若有前例則於答覆後附
「（歷史同IP同帳號：日期 INC 等N筆，前次回覆:…）」佐證。`--merged-root` 指定來源根目錄。

### 8.4 最新一期實跑（1151108-1151125）
- 歷史知識庫：人工答覆 1630 列（人為行為不沿用 387 列）、分類表 83 筆、配對鍵 38、C 類主機 10。
- 結果：填入 **66**（沿用歷史回覆 **33**、登入佐證 0）、保留既有 51、未找到 0。
- 「大量WAF事件」69 筆經目標IP分類：有歷史 C 標準之主機（.10/.11/.21/.9/.14）套該主機標準答覆；
  無歷史 C 標準之主機（.12/.13/.16/.17/.23/.71）走自動 `WAF已阻擋`。
