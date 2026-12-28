# mini_siem-main Merge Changelog

記錄從 `EH-SIEM-v5.14.0-R2` 與其他維護需求合併進 `mini_siem-main` 的已驗證變更。

## 1. PostgreSQL 寫入調校：安裝時詢問 HDD / SSD
- **修改檔案**：
  - `tools/postgres_write_tuning.py`：新增 `--storage {hdd,ssd}` 與 `STORAGE_PROFILES`（`hdd`: `random_page_cost=3.0`、`effective_io_concurrency=4`；`ssd`: `random_page_cost=1.1`、`effective_io_concurrency=200`）。
  - `install-services.sh`：安裝時互動式詢問 `1) HDD / RAID 0`、`2) SSD / NVMe`、`3) Skip`，並支援 `MINISIEM_PG_STORAGE=hdd|ssd`。
  - `tests/test_postgres_write_tuning.py`：新增 3 筆儲存裝置設定檔與安裝腳本提示測試。
- **驗證**：`bash -n install-services.sh` 通過；`pytest tests/test_postgres_write_tuning.py` → **13 passed, 1 skipped**（實機 PostgreSQL 測試略過）。

## 2. Feature A — Managed Detection 視覺化規則編輯器（對齊 EH-SIEM `universal/new`）
- **修改檔案**：
  - `templates/detection.html`：為 `kind === "match"` 規則新增 `#mdModePanel`（`single` / `threshold` / `absence` / `sequence`）、`#mdThresholdFields`、`#mdAbsenceFields` 與 6 列條件建構器 `#mdPredicateBuilder` / `#mdPredCombine` / `#mdPredRows`。
  - `static/detection.js`：新增 `MD_OPS`（涵蓋全部 10 個 `detection_predicate.OPERATORS`）、`syncMdModeVisibility`、`renderMdPredRows`、`initMdBuilders`、`collectMdExecution`、`coerceMdVal`、`collectMdPredicate`；僅在使用者實際編輯視覺化欄位時才覆寫 JSON，複雜巢狀 `all/any/not` 樹狀結構保留原始 JSON。
- **驗證**：`node --check static/detection.js` 通過；涵蓋於 `tests/test_managed_ui_and_exclusion_api.py`。

## 3. Feature B — Alert 一鍵建立 Rule Exclusion + 有界 Impact Preview（對齊 EH-SIEM `exclusion/new`）
- **修改檔案**：
  - `web_blueprints/detection.py`（限管理員）：
    - `GET /api/detection/alerts/<int:alert_id>/exclusion-draft`
    - `POST /api/detection/alerts/<int:alert_id>/exclusion/preview`（僅檢查告警證據最多 50 筆 + 最近 1–24 小時內 `logs` 上限 **200 筆**，不做全表掃描）
    - `POST /api/detection/alerts/<int:alert_id>/exclusion`（比對 `config_revision` 防 409 併發覆蓋，通過 `detection._validate_rule_exclusion` 後寫入 `rule["rule_exclusions"]` 上限 10 筆）
  - `templates/alert_workspace.html`：於 `Update` 面板下方新增 `#awExclusionPanel`。
  - `static/alert_workspace.js`：新增 `loadExclusionDraft`、`buildExcPredicate` 與 preview / create 按鈕事件。
- **明確排除**：依指示**未**新增舊版 `/security-alerts` 的 `/setup` 開關（未修改 `dashboard.py` 與 `templates/setup.html`）。
- **驗證**：`node --check static/alert_workspace.js`、`python3 -m py_compile web_blueprints/detection.py` 通過；`tests/test_managed_ui_and_exclusion_api.py` + `tests/test_eh_design_transfer.py` + `tests/test_postgres_write_tuning.py` → **22 passed, 1 skipped**。

## 4. `/ai` 頁面增強 — 原生 Gemini、多組 Profile、Preset、Egress 確認與清除按鈕
- **修改檔案**：
  - `ai_soc.py`（`LLMClient`）：
    - `api_style` 新增 `gemini`，`auto` 模式偵測到 `generativelanguage.googleapis.com` 自動切換。
    - 組合 `/v1beta/models/{model}:generateContent`（驗證模型名稱不含冒號、空白與路徑分隔字元），使用 `x-goog-api-key` 標頭。
    - 解析 `candidates[0].content.parts[*].text`（略過 `thought: true`）與 `usageMetadata`（`provider="gemini"`）。
  - `web_blueprints/ai.py`：
    - 新增 `local`、`openai`、`gemini`、`custom` 四組獨立 profile（`ai_profiles`、`ai_default_profile`、`ai_egress_approved`），各組 API key 分開加密存於 `ai_profile_key_<profile>`。
    - 儲存時同步寫回既有的 `ai_mode`、`ai_base_url`、`ai_model`、`ai_api_style`、`ai_api_key_encrypted`，與 `ai_worker.py` 及既有程式碼 100% 相容。
    - `POST /api/ai/config` 在啟用 external 且未勾選 `ai_egress_approved` 時回傳 400。
    - `POST /api/ai/test` 支援讀取所選 profile 的已存加密 key（保留不把已存 key 送到不同位址的防護）。
    - 新增管理員限定 `POST /api/ai/config/clear`（`scope=key|profile|all`）。
    - 回傳 `ai_presets`（Ollama、LM Studio、OpenAI、Google Gemini、Groq、OpenRouter）。
  - `templates/ai.html`：沿用原 `/ai` 頁面新增 `aiProfile`、`aiPreset`、`gemini` protocol 選項、`egressApproved` 勾選框、`clearKeyCfg`（Clear API key）與 `clearProfileCfg`（Clear & disable profile）按鈕；保留既有的 Responses API、三段 redaction 遮罩與 usage/cost 統計。
  - `tests/test_ai_multi_provider_gemini.py`：新增 3 筆單元測試。
- **驗證**：`python3 -m py_compile ai_soc.py web_blueprints/ai.py` 通過；`tests/test_ai_multi_provider_gemini.py` **3 passed**；`tests/test_ai_openai_integration.py` **23 passed**（無回歸）。

## 尚未執行之實機驗證
- 此環境未安裝 Flask，因此上述新增的 Flask 路由與瀏覽器 UI 互動尚未做 HTTP 端對端與實機瀏覽器測試。

## 5. Threat Intelligence（對齊 EH-SIEM `/siem/threat-intel/` Overview、Suppressions 與 Explorer）
- **保留既有後端**：`mini_siem-main` 原本已具備 `ioc_quality.py`、`ioc_connector.py`、`ioc_publication.py`、`/api/iocs/explore`、`/api/iocs/policy` 與 `/api/iocs/<id>/suppression`，故未覆寫核心資料流。
- **修改檔案**：
  - `web_blueprints/ioc_feeds.py`：新增 `_load_active_suppressions` 並開放 3 個可攜 SQL 端點（相容 SQLite 與 PostgreSQL，不修改 `dashboard.py`）：
    - `GET /api/ioc-overview`（`total`、`enabled`、`active_suppressions`、`matches_7d`、`feed_count`、`enabled_feed_count`、`policy` 摘要）
    - `GET /api/ioc-suppressions`（列出所有未過期的 indicator alert suppression）
    - `GET /api/ioc-search`（支援 `q` 子字串、`type`、`source`、`status=active|disabled|suppressed`、`severity` 與 `before` cursor 分頁，每頁上限 50 筆）
  - `templates/threatintel.html`：
    - 補上 `Active suppressions`、`Matches (7 days)`、`Feeds enabled` 統計卡與 `Alert policy` 摘要列。
    - 新增 `IOC Explorer (multi-filter search)` 面板（含分頁）與 `Active suppressions` 面板。
  - `static/ioc-explorer.js`：串接 `/api/ioc-overview`、`/api/ioc-suppressions`（含管理員一鍵 `Restore`）與 `/api/ioc-search`（含一鍵 `Inspect` 載入下方明細/CSV 匯出/抑制設定）。
  - `tests/test_threat_intel_overview_merge.py`：新增 2 筆單元測試（含過期 suppression 過濾驗證）。
- **驗證**：`node --check static/ioc-explorer.js`、`python3 -m py_compile web_blueprints/ioc_feeds.py` 通過；`pytest tests/test_threat_intel_overview_merge.py tests/test_ioc_saac.py tests/test_ioc_connector.py` → **18 passed**。

## 6. Telemetry Health 診斷頁（對齊 EH-SIEM `/siem/alerts/telemetry-diagnostics/`）
- **放置位置**：`Detection` 群組內、`ATT&CK Coverage` 下方的 `/telemetry-diagnostics`（`Telemetry Health`）。
- **修改 / 新增檔案**：
  - `templates/base.html`：新增側邊欄連結 `('/telemetry-diagnostics', 'Telemetry Health', '◌')`。
  - `web_blueprints/detection.py`：新增 `_build_telemetry_diagnostics` 與唯讀路由 `GET /telemetry-diagnostics`、`GET /api/detection/telemetry-diagnostics`（沿用 `source_profiles`、`TELEMETRY_KEY`、`UNPROFILED_KEY`，不做全表掃描，未改動 `dashboard.py`）。
  - `templates/telemetry_diagnostics.html`：新增診斷頁模板，呈現 `Needs attention`（Transport / Silence、Configuration、Parser 分類與建議動作）、`Condition & gap diagnostics`、`Source inventory`、靜默檢查與未建檔主機清單。
  - `tests/test_telemetry_diagnostics.py`：新增 2 筆單元測試。
- **驗證**：`python3 -m py_compile web_blueprints/detection.py` 通過；`pytest tests/test_telemetry_diagnostics.py tests/test_managed_ui_and_exclusion_api.py` → **5 passed**。

## 7. Detection Correlation 視覺化規則勾選表單
- **修改檔案**：`templates/detection_correlations.html`（未改動後端 API）
  - 將原本強制填寫 JSON 的 `members` textarea 改為視覺化勾選清單（`#corrMemberRows`）：每條啟用中的 managed rule 提供 checkbox、規則名稱與 ID，以及可直接修改的 behavior label（預設帶入 `rule.id`），並即時顯示已勾選數量（`#corrSelectedCount`）。
  - 送出時自動組裝成既有的 `{rule_id: behavior_label}` JSON；少於 2 條時即時提示。
  - 原 JSON textarea 改收合為選填的 `Advanced JSON override (optional)`（有填寫時優先覆蓋勾選結果）。
- **驗證**：擷取內嵌 `<script>` 並執行 `node --check` → 通過。

## 8. Detection Correlation 新增 `any_ip` 跨方向關聯（Source / Destination 皆可）
- **原因**：原本的 `detection_correlation.py` 只有 `source_ip`（只讀 `event["source_ip"]`），若同一個 IP 在事件 A 是目的端、在事件 B 是來源端，不會關聯在一起。
- **修改檔案**：
  - `detection_correlation.py`：
    - `SCOPES` 新增 `any_ip`，從 `event["source_ip"]` 與結構化欄位（`source.ip`、`destination.ip`、`dest.ip`、`dst.ip`、`field.srcip`、`field.dstip`、`field.src_ip`、`field.dst_ip`、`field.source_ip`、`field.destination_ip`、`field.src`、`field.dst`、`field.ip`、`field.client_ip`、`field.remote_ip`、`field.remip`）擷取最多 8 個合法 IP（排除 `0.0.0.0` / `::`）。
    - `consume()` 對 `any_ip` 會逐一以 `digest(["ip", ip])` 分組評估；一旦在時間窗內湊滿 2–3 個 detection，告警會直接帶出 `source_ip = matched_ip` 與 `detail["matched_ip"]`。
  - `templates/detection_correlations.html`：`Group by` 下拉選單將 `any_ip` 預設選中，顯示為 `any_ip — Any IP (source or destination)`。
  - `tests/test_correlation_any_ip.py`：新增 2 筆單元測試驗證跨 source / destination IP 關聯成單一 incident alert。
- **驗證**：`python3 -m py_compile detection_correlation.py` 通過；`pytest tests/test_correlation_any_ip.py` → **2 passed**。

## 9. On-demand External Reputation Lookup (`/threatintel`)
- Added `ioc_reputation.py` (stdlib-only) supporting single-indicator reputation checks for **IP / Domain / MD5 / SHA1 / SHA256** across:
  - **VirusTotal v3** (`GET /api/v3/{ip_addresses,domains,files}/{target}`, `x-apikey`)
  - **AbuseIPDB v2** (`GET /api/v2/check?ipAddress=...&maxAgeInDays=90`, `Key`, IP only)
  - **AlienVault OTX v1** (`GET /api/v1/indicators/{IPv4,IPv6,domain,file}/{target}/general`, `X-OTX-API-KEY`)
  - **MISP** (`POST {origin}/attributes/restSearch`, `Authorization`)
- Safeguards: auto-detect & validate indicator, block private/reserved IPs and internal TLDs for public providers (MISP allows private targets), mandatory `public_confirm` checkbox for public providers, per-provider in-memory TTL cache + sliding-window rate limits (defaults match free tiers), no-redirect HTTP opener, 10s timeout / 2 MiB response cap, safe scalar projection, encrypted API keys at rest via `secretbox` (`app_config` keys `ioc_rep_key_<provider>`), recent history ring buffer (`ioc_rep_history`, max 100).
- Added API routes in `web_blueprints/ioc_feeds.py` (no `dashboard.py` / `setup.html` edits):
  - `GET /api/ioc-reputation/providers`
  - `PUT /api/ioc-reputation/providers/<provider>` (admin only)
  - `POST /api/ioc-reputation/lookup`
  - `GET /api/ioc-reputation/history`
- Added UI panel in `templates/threatintel.html` + `static/ioc-reputation.js` (auto-detect input, provider checkboxes, confirmation toggle, collapsible admin API settings, recent lookup history).
- Verified:
  - `python3 -m py_compile ioc_reputation.py web_blueprints/ioc_feeds.py tests/test_ioc_reputation.py` → OK
  - `node --check static/ioc-reputation.js` → OK
  - `python3 -m pytest -q tests/test_ioc_reputation.py tests/test_threat_intel_overview_merge.py tests/test_ioc_saac.py tests/test_ioc_connector.py` → `23 passed`
- NOT_RUN: live Flask HTTP / browser UI / live external API key calls (no Flask or API keys in sandbox).

## 10. Alert Workspace Reputation Link, IOC Import History, Detection Queue Issues, and Worker Capacity
- **Alert Workspace → External Reputation Lookup**:
  - Added `#awReputationPanel` in `templates/alert_workspace.html` + handlers in `static/alert_workspace.js`.
  - Auto-suggests visible IPv4 candidates from alert entities/evidence, lets analysts check enabled providers directly via `POST /api/ioc-reputation/lookup` with `public_confirm`.
- **IOC Import History**:
  - Added `GET /api/ioc-import-history` in `web_blueprints/ioc_feeds.py` (reads `ioc_feeds` ordered by `last_fetch_at DESC`, strips query/fragment from URLs, categorizes `ok` / `error` / `never`, aggregates summary counts).
  - Added `#iocImportHistoryPanel` in `templates/threatintel.html` + `static/ioc-import-history.js`.
- **Detection Queue Issues**:
  - Added `_build_detection_queue_issues`, `GET /detection-queue`, and `GET /api/detection/queue-issues` in `web_blueprints/detection.py`.
  - Added `templates/detection_queue.html` and nav link under `Detection` in `templates/base.html`.
- **Worker Capacity**:
  - Added `_build_worker_capacity` (reusing `capacity.scan()` / `capacity.recommend()` / `capacity.ingest_settings()`), `GET /worker-capacity`, and `GET /api/detection/worker-capacity` in `web_blueprints/detection.py`.
  - Added `templates/worker_capacity.html` and nav link under `Admin` in `templates/base.html`.
- Verified:
  - `python3 -m py_compile web_blueprints/ioc_feeds.py web_blueprints/detection.py tests/test_ops_and_import_history.py` → OK
  - `node --check static/ioc-import-history.js static/alert_workspace.js static/ioc-reputation.js` → OK
  - `python3 -m pytest -q tests/test_ops_and_import_history.py tests/test_ioc_reputation.py tests/test_threat_intel_overview_merge.py tests/test_telemetry_diagnostics.py tests/test_managed_ui_and_exclusion_api.py` → `15 passed`
- NOT_RUN: live Flask HTTP / browser UI / live listener status checks (no Flask or running listener in sandbox).

## 11. Self-Audit Fixes & Real Flask Smoke Verification
- **Fixed (`web_blueprints/detection.py`)**: `_build_detection_queue_issues` previously queried a non-existent `ai_queue` table; updated to query the real `alerts.ai_status` queue (`IS NULL OR 'pending'`, `'error'`), matching `web_blueprints/ai.py`.
- **Fixed (`web_blueprints/ioc_feeds.py`)**: `lookup_reputation` previously expected `auth.current_user()` to return a `dict`, so history always logged `"analyst"`; updated to handle string usernames returned by `auth.current_user()`.
- **Fixed (`web_blueprints/detection.py`)**: `_build_worker_capacity` now passes `db_config` into `capacity.scan(db_config=db_cfg)` so SQLite disk-space checks target the real DB path.
- **Fixed (`tests/test_ops_and_import_history.py`)**: removed module-level `sys.modules["flask"]` stub that polluted other test modules when Flask is installed; now uses real Flask app contexts and real `alerts.ai_status` schema.
- **Verified (with real Flask)**:
  - `py_compile`, `node --check`, `bash -n` → OK
  - `python3 -m pytest -q` across 11 relevant test files → **`72 passed, 1 skipped`**
  - Real Flask `test_client()` smoke test across 10 routes (`/threatintel`, `/api/ioc-reputation/providers`, `/api/ioc-reputation/history`, `/api/ioc-import-history`, `/detection-queue`, `/api/detection/queue-issues`, `/worker-capacity`, `/api/detection/worker-capacity`, `/telemetry-diagnostics`, `/detection-correlations`) + `PUT /api/ioc-reputation/providers/virustotal` + unconfirmed `POST /api/ioc-reputation/lookup` + history user check (`'admin'`) → **all HTTP 200 OK**.
- **NOT_RUN**: live browser UI interaction, live `mini-siem-listener` telemetry/capacity data, and live external API calls to real VirusTotal / AbuseIPDB / OTX / MISP keys.

## 12. Full-Repo Audit & Fixes
- Ran full-repo checks across `mini_siem-main`:
  - `python3 -m compileall -q` → OK
  - `node --check static/*.js` → OK
  - `bash -n *.sh` → OK
  - `python3 -m pytest -q` (entire `tests/` suite, 834 tests) → caught 2 real regressions from our earlier `/ai` multi-provider edit (both now fixed and re-verified):
    1. **Security fix (`web_blueprints/ai.py`, `api_ai_test`)**: `cfg = dict(current)` copied `current["ai_api_key"]`, so `not cfg.get("ai_api_key")` was always `False` and bypassed the check blocking a saved API key from being sent to a changed draft `ai_base_url`. Replaced with explicit `profile_key_matched` flag.
    2. **UI guard (`templates/ai.html`)**: changed `if (presetSel && presetSel.options.length <= 1)` to `if (presetSel && presetSel.options && presetSel.options.length <= 1)` so it does not throw when `options` is missing.
- Re-verification after fixes:
  - `python3 -m pytest -q tests/test_workflow_recovery.py tests/test_workflow_ui_runtime.py tests/test_ai_multi_provider_gemini.py tests/test_ai_openai_integration.py tests/test_triage_and_near_miss.py` → **`60 passed`**
  - Pre-existing baseline note: `tests/test_installer_and_health_wiring.py::test_archive_disk_shown_when_archive_is_on_another_filesystem` fails in this sandbox (unmodified `health.py` behavior when `tmp_path/archive` does not exist yet on the container mount).

## 13. Audit Report Fixes (Items 1–6 & Smaller Issues)
1. **AI profile key preservation (`web_blueprints/ai.py`)**: before switching profiles, encrypt the outgoing active key into `_profile_key_name(default_profile)` if that slot is empty; then load target profile's key or pass `""` through `save_ai_config` instead of deleting DB rows directly.
2. **Fail-closed AI egress enforcement (`web_blueprints/ai.py`, `ai_worker.py`)**: check the resulting state (`resulting_enabled and prospective_mode == "external" and not resulting_egress` → `400`) on save; added `egress_allowed()` (migrating legacy external installs with a saved key once to `ai_egress_approved='true'`) and enforce fail-closed egress in `api_ai_triage`, `api_ai_chat`, and `TriageWorker.run_once()`.
3. **`any_ip` correlation deduplication (`detection_correlation.py`)**: fingerprint evidence by `[policy_id, sorted_log_ids]`, merge identical/subset evidence sets within the same `consume()` call and skip previously fired overlapping sets within cooldown via `state["fired"]`; store all addresses in `detail["matched_ips"]` and use the first as `alert.source_ip`. Kept `any_ip` as the default for new policies.
4. **Analyst RBAC for reputation lookup (`auth.py`, `ARTIFACT_MANIFEST.json`, `RELEASE_PROOF`)**: added `"ioc_feeds_api.lookup_reputation"` to the `soc` (admin + analyst) allowlist; provider configuration stays admin-only. Refreshed `ARTIFACT_MANIFEST.json` and `tools/dashboard_start_guard.py` `RELEASE_PROOF`.
5. **Worker Capacity (`web_blueprints/detection.py`)**: calls `_svc.db_config()` instead of passing the function object, reads actual `capacity.ingest_settings()` keys, and returns `status="unknown"` with error text when scanning fails.
6. **Test isolation & suite hygiene**: removed `del sys.modules["web_blueprints.*"]` from `tests/test_ai_multi_provider_gemini.py`, `tests/test_managed_ui_and_exclusion_api.py`, `tests/test_telemetry_diagnostics.py`, and `tests/test_threat_intel_overview_merge.py` so real Flask modules are preserved; updated `tests/test_ops_and_import_history.py` to use `monkeypatch.setattr`; added `tests/test_audit_fixes.py`.
- **Smaller issues**:
  - Exclusion preview (`web_blueprints/detection.py`): loads `det_config` and `patterns` once per request, selects stored columns and uses `fields_json` when present (re-parsing `raw` only when none stored).
  - Reputation history (`web_blueprints/ioc_feeds.py`): persists each lookup in `audit_log` (`action='ioc_reputation_lookup'`) and reads the last 100 entries from `audit_log` (eliminating `app_config` lost-entry race).
- **Verified**:
  - `tests/test_audit_fixes.py` → **`6 passed`**
  - `tests/test_dashboard_start_guard.py` → **`8 passed`**
  - New tests first + affected suites (14 files) → **`98 passed`**, then fixed `test_item3` fixture (`6 passed`)
  - Full repo `pytest` (840 tests) → **`835 passed, 3 skipped, 2 failed`** (one was `test_dashboard_start_guard.py`, now fixed and `8 passed`; the only remaining failure is the pre-existing sandbox mount test `tests/test_installer_and_health_wiring.py::test_archive_disk_shown_when_archive_is_on_another_filesystem`).
