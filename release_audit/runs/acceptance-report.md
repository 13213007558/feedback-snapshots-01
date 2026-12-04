# Yard 跨文件索引出处核验 · 验收报告

- 生成时间: 2026-12-04T18:08:27Z
- Ruby: 3.3.12 (/opt/homebrew/Cellar/ruby@3.3/3.3.12/bin/ruby)
- YARD: 0.9.46 (仓库内 `lib/yard`)
- 断言: **51 通过 / 0 失败**（共 51）
- CLI 调用: 20 次，全部退出码 0: true

## 断言明细

- ✅ PASS  00 build exits 0
- ✅ PASS  00 charge object registered from extension file
- ✅ PASS  00 charge definition is the @!method registration site
- ✅ PASS  00 charge has no explicit ruby_def site yet
- ✅ PASS  00 extension references are pending before file 2 exists
- ✅ PASS  00 every pending reference carries structured missing evidence
- ✅ PASS  00 pending references are queryable via CLI (JSON)
- ✅ PASS  00 pending text query names the missing target and evidence
- ✅ PASS  00 native YARD .yardoc reopens the registered charge with directive summary
- ✅ PASS  01 order A build exits 0
- ✅ PASS  01 complete input indexes all seven objects
- ✅ PASS  01 displayed definition is the real def in file 2
- ✅ PASS  01 displayed description comes from the file 2 def comment
- ✅ PASS  01 extension registration evidence is retained alongside the canonical def
- ✅ PASS  01 all 13 references resolve for the complete input
- ✅ PASS  01 extension @see absolute reference resolves to the file 2 target at its def site
- ✅ PASS  01 YARD native order-A view anchors the first-registered directive location
- ✅ PASS  01 persisted YARD .yardoc reopens with the merged order-A state
- ✅ PASS  02 order B build exits 0
- ✅ PASS  03 parity command exits 0
- ✅ PASS  03 same complete input yields identical canonical object identity and sources
- ✅ PASS  03 both orders index the same object/reference counts
- ✅ PASS  03 raw YARD native view is order-sensitive for the split method (documented, not hidden)
- ✅ PASS  02 order B native charge anchors the real def but keeps the directive wording
- ✅ PASS  02 canonical charge provenance is unchanged under order B
- ✅ PASS  02 order B .yardoc reopens with the order-B merged native wording
- ✅ PASS  04 v1 baseline charge summary is the original wording
- ✅ PASS  04 exactly one comment line changed in one file
- ✅ PASS  04 incremental build exits 0
- ✅ PASS  04 YARD native .yardoc was reused and only the changed file reparsed
- ✅ PASS  04 change report marks exactly the charge description as updated
- ✅ PASS  04 reopened index records the exact old -> new description and source line
- ✅ PASS  04 charge record carries updated reuse state and verification lineage
- ✅ PASS  04 six unchanged objects reuse their verified sources and fingerprints
- ✅ PASS  04 reused target definition keeps the same fingerprint/source
- ✅ PASS  04 all 13 references remain resolved and reused
- ✅ PASS  04 reopen report visibly states the updated wording and reused sources
- ✅ PASS  04 reopen JSON report exposes updated and reused sections
- ✅ PASS  04 query finds the reopened charge with the new summary
- ✅ PASS  04 incrementally reused YARD .yardoc reopens with the revised comment
- ✅ PASS  05 missing-target build exits 0
- ✅ PASS  05 only extension-side objects remain after removing target file
- ✅ PASS  05 related references survive as queryable pending state (5 pending, 1 self-resolved)
- ✅ PASS  05 every cross-file reference from the extension file is pending at its exact source line
- ✅ PASS  05 pending references record which evidence is missing
- ✅ PASS  05 reuse lineage records resolved -> pending transition for the @see reference
- ✅ PASS  05 change report lists the four removed target objects
- ✅ PASS  05 CLI pending query lists all five references with missing-evidence detail
- ✅ PASS  05 pending references are available as structured JSON
- ✅ PASS  05 reopened index report has a pending section
- ✅ PASS  05 native yardoc for the reduced project reopens with the extension-only objects

## 关键产物

- `transcript`: `release_audit/runs/transcript.txt`
- `stage_00`: `release_audit/runs/00_registration_only`
- `stage_01`: `release_audit/runs/01_order_a/index.json`
- `stage_02`: `release_audit/runs/02_order_b/index.json`
- `parity`: `release_audit/runs/03_parity/parity.json`
- `incremental_v2`: `release_audit/runs/04_incremental/index-v2.json`
- `incremental_report`: `release_audit/runs/04_incremental/reopen-report.txt`
- `missing_index`: `release_audit/runs/05_missing_target/index-missing.json`
- `missing_pending_query`: `release_audit/runs/05_missing_target/pending-query.txt`

## 复跑

```sh
sh release_audit/run_acceptance.sh
```
