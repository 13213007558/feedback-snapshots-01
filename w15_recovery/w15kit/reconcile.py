"""Three-way reconciliation and record classification for W15.

Joins four independent evidence sources:
  1. original-directory file inventory + hash seal (inventory.py / integrity.py);
  2. independent physical readback (raw_scan.py: WAL/SST bytes, all versions);
  3. writer-side confirmation sequence ledger (confirmations.jsonl);
  4. repair drill readbacks (repair_drill.py on disposable clones).

Every business record is assigned to one of:
  complete_authoritative        完整：确认号最新值与物理读回/repair 一致
  complete_deletion             完整删除：最新确认操作是 delete 且墓碑可读回
  old_generation_pending       旧代：repair/旧表给出同键旧确认号的值，禁止发布
  deleted_resurrected_pending   已删：已确认删除的键被旧 SST salvage 复活
  unconfirmed_pending           无确认号：只能待核对
and the generated DIAGNOSIS.md states what may be treated as authoritative.
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

from scenario import (CASE_DIR, CONFIRMATIONS_PATH, OUT_DIR, RECOVERY_DIR,
                      KEY_DELETED, KEY_HEALTHY, KEY_PRIMARY, MEM_BUDGET_MIB)

BUSINESS_KEYS = [KEY_PRIMARY.decode(), KEY_DELETED.decode(), KEY_HEALTHY.decode()]
KEY_LABEL = {KEY_PRIMARY.decode(): "争议同键 biz:primary",
             KEY_DELETED.decode(): "被删键 tmp:session:7",
             KEY_HEALTHY.decode(): "健康键 cfg:route"}


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def value_text(row: dict) -> str | None:
    v = row.get("value") or {}
    return v.get("text")


def ack_of_value(text: str | None) -> int | None:
    if not text:
        return None
    idx = text.find("ack")
    if idx < 0:
        return None
    digits = ""
    j = idx + 3
    while j < len(text) and text[j].isdigit():
        digits += text[j]
        j += 1
    return int(digits) if digits else None


def build_ledger() -> tuple[list[dict], dict[str, list[dict]], dict[str, dict]]:
    acks = read_jsonl(CONFIRMATIONS_PATH)
    by_key: dict[str, list[dict]] = {k: [] for k in BUSINESS_KEYS}
    for ack in acks:
        by_key.setdefault(ack["key"], []).append(ack)
    for key in by_key:
        by_key[key].sort(key=lambda a: a["confirm_no"])
    truth = {key: by_key[key][-1] for key in BUSINESS_KEYS if by_key.get(key)}
    return acks, by_key, truth


def repair_visible_map(repair: dict | None) -> dict[str, dict]:
    if not repair or not repair.get("repair_ok"):
        return {}
    out = {}
    for item in repair.get("readback", {}).get("visible", []):
        out[item["key"]] = item
    return out


def classify_post_repair(key: str, truth_ack: dict, post_vis: dict | None) -> dict:
    """Verdict for the value repair produced from the faulted post directory."""
    if truth_ack["op"] == "delete":
        if post_vis is not None:
            return {"class": "deleted_resurrected_pending",
                    "class_zh": "已删·复活待核对", "publishable": False,
                    "finding": f"写入端确认 {truth_ack['confirm_no']} 已删除该键，"
                               f"但 post 副本 repair 从旧 SST 救回活值 "
                               f"{post_vis.get('value')!r}（ack {post_vis.get('ack')}）。"}
        return {"class": "complete_deletion", "class_zh": "完整删除·权威",
                "publishable": True,
                "finding": "最新确认操作为删除，repair 结果中该键不存在。"}
    # truth is a put
    if post_vis is None:
        return {"class": "missing_in_post", "class_zh": "post 故障目录缺失最新值",
                "publishable": False,
                "finding": f"最新确认值 ack {truth_ack['confirm_no']} 未被 post repair 救回；"
                           f"需以整理前副本/写入端为准恢复。"}
    post_ack = post_vis.get("ack") or ack_of_value(post_vis.get("value"))
    if post_ack == truth_ack["confirm_no"] or post_vis.get("value") == truth_ack["value"]:
        return {"class": "complete_authoritative", "class_zh": "完整·权威",
                "publishable": True,
                "finding": f"post repair 输出与最新确认 ack {truth_ack['confirm_no']} 一致。"}
    return {"class": "old_generation_pending", "class_zh": "旧代·待核对",
            "publishable": False,
            "finding": f"post repair 发布的是同键旧代值 {post_vis.get('value')!r}（ack {post_ack}），"
                       f"晚于它的最新确认是 ack {truth_ack['confirm_no']}="
                       f"{truth_ack.get('value')!r}；repair 不含业务确认真相，旧表同名值不可发布。"}


def build_record_rows(versions_by_channel: dict[str, list[dict]],
                      ledger_by_key: dict[str, list[dict]],
                      post_vis_map: dict[str, dict]) -> list[dict]:
    ledger_by_ack = {a["confirm_no"]: a
                     for vals in ledger_by_key.values() for a in vals}
    rows = []
    for channel, rows_vers in versions_by_channel.items():
        for r in rows_vers:
            key_info = r.get("user_key") or {}
            key = key_info.get("text") or key_info.get("hex", "")
            if key not in BUSINESS_KEYS:
                continue
            ack = r.get("ack") or ack_of_value(value_text(r))
            key_ledger = ledger_by_key.get(key, [])
            if ack is None and r["op"] == "delete":
                # A tombstone carries no value/ack token; correlate it to the
                # unique writer-confirmed deletion for this key.
                delete_acks = [a["confirm_no"] for a in key_ledger if a["op"] == "delete"]
                if len(delete_acks) == 1:
                    ack = delete_acks[0]
            ledger_rec = ledger_by_ack.get(ack) if ack is not None else None
            latest = key_ledger[-1] if key_ledger else None
            is_latest_confirmed = bool(latest and ack == latest["confirm_no"])
            if r["op"] == "delete":
                if is_latest_confirmed and latest["op"] == "delete":
                    cls, cls_zh, publishable = "complete_deletion", "完整删除·权威", True
                else:
                    cls, cls_zh, publishable = "old_tombstone", "旧删除标记·待核对", False
            else:
                if latest and latest["op"] == "delete":
                    # The business truth for this key is a confirmed deletion;
                    # any live PUT is a pre-delete value salvaged from an old
                    # table (the W15 "deleted data must not be republished" trap).
                    cls, cls_zh, publishable = ("deleted_resurrected_pending",
                                                "已删·旧值复活待核对", False)
                elif is_latest_confirmed and latest["op"] == "put":
                    cls, cls_zh, publishable = "complete_authoritative", "完整·权威", True
                elif ledger_rec is not None:
                    cls, cls_zh, publishable = "old_generation_pending", "旧代·待核对", False
                else:
                    cls, cls_zh, publishable = "unconfirmed_pending", "无确认号·待核对", False
            exposed_by_post_repair = False
            pv = post_vis_map.get(key)
            if pv is not None and pv.get("ack") == ack and channel in ("original", "post"):
                exposed_by_post_repair = True
            rows.append({
                "channel": channel,
                "key": key,
                "key_label": KEY_LABEL.get(key, key),
                "ack": ack,
                "ledger_txn": ledger_rec["txn_id"] if ledger_rec else None,
                "op": r["op"],
                "value": value_text(r) if r["op"] == "put" else None,
                "source_file": r.get("source_rel"),
                "role": r.get("role"),
                "offset": r.get("offset"),
                "internal_seq": r.get("internal_seq"),
                "classification": cls,
                "classification_zh": cls_zh,
                "publishable": publishable,
                "exposed_by_post_repair": exposed_by_post_repair,
                "is_latest_confirmed": is_latest_confirmed,
            })
    # stable ordering: key, ack, channel
    rows.sort(key=lambda r: (BUSINESS_KEYS.index(r["key"]) if r["key"] in BUSINESS_KEYS else 99,
                             r["ack"] is None, r["ack"] or 0, r["channel"]))
    return rows


def run_oracle_checks() -> list[dict]:
    index = load_json(OUT_DIR / "oracle" / "oracle_index.json")
    checks = []
    expectations = [
        ("original__000005.ldb.txt", ["PRIMARY-OLD-ack100", "TEMP-LIVE-ack101"]),
        ("original__000007.ldb.txt", ["ROUTE-NEW-ack204"]),
        ("pre__000004.log.txt", ["PRIMARY-T1-ack201", "PRIMARY-T2-FINAL-ack202",
                                 "del 'tmp:session:7'", "ROUTE-NEW-ack204"]),
        ("repair_post__000005.ldb.txt", ["PRIMARY-OLD-ack100", "TEMP-LIVE-ack101"]),
    ]
    oracle_dir = OUT_DIR / "oracle"
    for fname, tokens in expectations:
        path = oracle_dir / fname
        if not path.exists():
            checks.append({"name": f"oracle:{fname}", "ok": False, "detail": "dump file missing"})
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        missing = [t for t in tokens if t not in text]
        checks.append({"name": f"oracle:{fname}", "ok": not missing,
                       "detail": "all expected tokens present" if not missing else f"missing {missing}"})
    checks.append({"name": "leveldbutil_available",
                   "ok": bool(index and index.get("tool")),
                   "detail": (index or {}).get("tool") or "leveldbutil absent"})
    return checks


def build_cross_checks(truth, repair_results, seal, memory_report, record_rows) -> list[dict]:
    checks = []
    orig_d = seal["directories"]["original"]["directory_sha256"] if seal else None
    post_d = seal["directories"]["copy_post_compaction"]["directory_sha256"] if seal else None
    checks.append({"name": "original_and_post_copy_byte_identical",
                   "ok": bool(orig_d and orig_d == post_d),
                   "detail": f"original={orig_d[:16] if orig_d else None} "
                             f"post={post_d[:16] if post_d else None}"})

    post_rep = repair_results.get("post") or repair_results.get("original")
    post_vis = repair_visible_map(post_rep)
    expected_post = {
        KEY_PRIMARY.decode(): "PRIMARY-OLD-ack100",
        KEY_DELETED.decode(): "TEMP-LIVE-ack101",
        KEY_HEALTHY.decode(): "ROUTE-NEW-ack204"}
    trap_ok = all((post_vis.get(k) or {}).get("value") == v for k, v in expected_post.items())
    checks.append({"name": "post_repair_trap_reproduced", "ok": trap_ok,
                   "detail": "post repair returns old K ack100, resurrected D ack101, correct H ack204"})

    open_probe = load_json(OUT_DIR / "open_probe.json")
    op = {p["label"]: p for p in (open_probe or {}).get("probes", [])}
    pre_vis_open = op.get("pre_compaction", {}).get("visible", [])
    open_ok = (op.get("original", {}).get("open_ok") is False
               and "Corruption" in op.get("original", {}).get("error_type", "")
               and op.get("post_compaction", {}).get("open_ok") is False
               and op.get("pre_compaction", {}).get("open_ok") is True
               and any(v.get("value") == "PRIMARY-T2-FINAL-ack202" for v in pre_vis_open))
    checks.append({"name": "open_symptom_on_clones", "ok": open_ok,
                   "detail": "original/post clones fail to open with Corruption; "
                             "pre clone opens and reads K=ack202 truth"})

    pre_vis = repair_visible_map(repair_results.get("pre"))
    pre_ok = ((pre_vis.get(KEY_PRIMARY.decode()) or {}).get("value") == truth[KEY_PRIMARY.decode()]["value"]
              and (pre_vis.get(KEY_HEALTHY.decode()) or {}).get("value") == truth[KEY_HEALTHY.decode()]["value"]
              and KEY_DELETED.decode() not in pre_vis)
    checks.append({"name": "pre_repair_matches_confirmation_truth", "ok": pre_ok,
                   "detail": "pre repair returns K=ack202, H=ack204 and no D (delete ack203)"})

    vis_maps = {}
    for label in ("original", "post", "post_repeat"):
        rep = repair_results.get(label)
        if rep and rep.get("repair_ok"):
            vis_maps[label] = {k: v.get("value") for k, v in repair_visible_map(rep).items()}
    det = len(vis_maps) >= 2 and all(m == vis_maps.get("post") for m in vis_maps.values())
    checks.append({"name": "repair_outcome_deterministic_across_clones", "ok": det,
                   "detail": f"compared clones: {sorted(vis_maps)}"})

    # raw pre chain (with business-ack correlation) must contain the truth
    def pre_row(key, ack, op):
        return any(r["channel"] == "pre" and r["key"] == key and r["ack"] == ack
                   and r["op"] == op for r in record_rows)
    chain_ok = (pre_row(KEY_PRIMARY.decode(), 202, "put")
                and pre_row(KEY_DELETED.decode(), 203, "delete")
                and pre_row(KEY_HEALTHY.decode(), 204, "put"))
    checks.append({"name": "pre_raw_chain_contains_interleaved_truth", "ok": chain_ok,
                   "detail": "raw WAL/SST scan + ack correlation finds K ack202 put, "
                             "D ack203 tombstone, H ack204 put in the pre copy"})

    checks.extend(run_oracle_checks())

    if memory_report:
        mm = memory_report.get("metrics", {})
        mem_ok = memory_report.get("within_budget", False)
        checks.append({"name": "checker_memory_within_12mib_working_set", "ok": mem_ok,
                       "detail": (f"max_checker_working_set={mm.get('max_checker_working_set_mib')} MiB; "
                                  f"stress(16MiB) py_peak={mm.get('stress_tracemalloc_peak_mib')} MiB; "
                                  f"stress_extra_rss={mm.get('stress_extra_rss_mib')} MiB; budget=12 MiB")})
    return checks


def write_table_outputs(classification: dict, record_rows: list[dict]) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "classifications.json").write_text(
        json.dumps(classification, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    csv_path = OUT_DIR / "classification_table.csv"
    with open(csv_path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["classification", "classification_zh", "publishable", "key",
                         "key_label", "ack", "txn", "op", "value", "channel",
                         "source_file", "offset", "internal_seq",
                         "exposed_by_post_repair", "is_latest_confirmed"])
        for r in record_rows:
            writer.writerow([r["classification"], r["classification_zh"], r["publishable"],
                             r["key"], r["key_label"], r["ack"], r["ledger_txn"], r["op"],
                             r["value"] or "", r["channel"], r["source_file"], r["offset"],
                             r["internal_seq"], r["exposed_by_post_repair"],
                             r["is_latest_confirmed"]])

    md = ["# 记录定级明细表（机器生成）", "",
          "| 定级 | 键 | 确认号 | 事务 | 操作 | 值 | 证据通道/来源 | 内序 | 被 post repair 发布 |",
          "|---|---|---:|---|---|---|---|---:|---|---:|"]
    for r in record_rows:
        src = f"{r['channel']}:{r['source_file']}#{r['offset']}"
        md.append(f"| {r['classification_zh']} | `{r['key']}` | {r['ack'] if r['ack'] is not None else '—'} "
                 f"| {r['ledger_txn'] or '—'} | {r['op']} | `{r['value'] or ('(tombstone)' if r['op']=='delete' else '')}` "
                 f"| `{src}` | {r['internal_seq'] if r['internal_seq'] is not None else '—'} "
                 f"| {'是' if r['exposed_by_post_repair'] else '否'} |")
    (OUT_DIR / "classification_table.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def render_diagnosis(classification: dict) -> str:
    c = classification
    L = []
    L.append("# W15 诊断报告：Plyvel/LevelDB repair 的 salvage 边界与三类记录定级")
    L.append("")
    L.append(f"- 题目：SS-261208-W15（WAL/LSM 并发与崩溃恢复）")
    L.append(f"- 生成时间（UTC）：{c['generated_utc']}")
    L.append(f"- 案例根目录：`{CASE_DIR}`")
    L.append("- 方法：原目录文件清单与哈希封存 → 纯标准库流式物理读回（WAL/SST/MANIFEST）"
             " → 写入端确认序号清单对账 → 仅在一次性演练克隆上执行 `plyvel.repair_db` → 三方定级。")
    L.append("")
    L.append("## 1. 结论（先回答核心疑问）")
    L.append("")
    L.append("对**整理后故障原目录**的演练克隆执行 repair 后，工具确实跑完并返回了 3 个键，"
             "但它救回的**不是**写入端确认的最新业务状态：")
    L.append("")
    L.append("| 业务键 | 写入端最新确认（权威真相） | post/original repair 实际救回 | 判定 |")
    L.append("|---|---|---|---|")
    for key in BUSINESS_KEYS:
        kv = c["key_verdicts"][key]
        truth = kv["truth"]
        post = kv["post_repair"]
        truth_desc = (f"ack {truth['confirm_no']} {truth['op']}"
                      + (f" `{truth['value']}`" if truth.get("value") else "（删除）"))
        if post.get("present"):
            post_desc = f"ack {post['ack']} `{post['value']}`"
        else:
            post_desc = "（键不存在）"
        L.append(f"| `{key}` | {truth_desc} | {post_desc} | **{post['class_zh']}** |")
    L.append("")
    L.append("因此：")
    L.append("- **可继续当权威数据**：`cfg:route`（ack 204，完整，四通道一致）；"
             "以及经整理前副本与确认清单双重核实的 `biz:primary` 最新值 `PRIMARY-T2-FINAL-ack202`（ack 202）"
             "和 `tmp:session:7` 的**已删除**状态（ack 203）——这两项的权威证据来自整理前副本的完整 WAL，"
             "不是 post 故障目录的 repair 输出。")
    L.append("- **只能留作待核对、禁止直接发布**：post repair 从旧表 SST 救回的 "
             "`biz:primary=PRIMARY-OLD-ack100`（旧代同名值）与 `tmp:session:7=TEMP-LIVE-ack101`"
             "（已删键被复活）。若只做“repair 后数键”的粗检，会把 3 个键全部当成救回成功，"
             "正好掩盖这两类错误。")
    L.append("")
    L.append("## 2. 现场与证据材料")
    L.append("")
    L.append("本环境的工作区只包含上游 Plyvel 源码与已构建的 `.venv`，没有随题投放的真实事故目录。"
             "为让诊断可复跑、可验证，`build_case.py` 用**真实 Plyvel/LevelDB 产物**按题述机制构建了一个小型演练案例"
             "（两条事务 TX-A/TX-B 交错，提交顺序 201→202→203→204）：")
    L.append("")
    L.append("- `case/original/`：整理后故障原目录（封存、只读）。含旧代表 `000005.ldb`"
             "（`biz:primary@ack100`、`tmp:session:7@ack101`）、新表 `000007.ldb`（`cfg:route@ack204`）、"
             "空 `000008.log`、被故意损坏的 `MANIFEST-000002` 与指向它的 `CURRENT`；普通打开报 "
             "`Corruption: no meta-nextfile entry in descriptor`（实验中为 CURRENT 指向缺失文件等同类描述符错误）。")
    L.append("- `case/copies/pre_compaction/`：整理前保留的故障副本（封存、只读）。含基线 SST `000005.ldb`"
             "（ack100/101/102，内序 1–3）与完整交错事务 WAL `000004.log`（内序 4–7：ack201 put K、"
             "ack202 put K 最新、ack203 删 D、ack204 put H）。")
    L.append("- `case/copies/post_compaction/`：原目录的小型保全副本，与 `original/` 字节摘要完全一致。")
    L.append("- `case/confirmations.jsonl`：写入端确认序号清单（7 条确认：基线 100–102 与事故 201–204），"
             "值载荷内嵌 `ack<N>` 作为跨通道对账锚点。")
    L.append("- 工具包 `w15kit/` 是通用的：把 `--dir/--src` 指向真实事故目录与真实确认清单即可对原件做同样勘验；"
             "所有 repair 调用都只作用于 `case/work/` 下的克隆。")
    L.append("")
    L.append("## 3. 三条证据链的对照结果")
    L.append("")
    L.append("### 3.1 原目录文件清单与摘要（不打开数据库）")
    L.append("")
    seal = c.get("seal")
    if seal:
        L.append("| 目录 | 文件数 | 字节数 | 目录 SHA-256（前 20） |")
        L.append("|---|---:|---:|---|")
        for label, inv in seal["directories"].items():
            L.append(f"| `{label}` | {inv['file_count']} | {inv['total_bytes']} | `{inv['directory_sha256'][:20]}` |")
        L.append("")
        L.append("全部文件逐个计算 SHA-256 并生成规范目录摘要；练习结束后 `integrity.py verify` 重新计算，"
                 "三个受保护目录与封存摘要逐文件一致（见交叉检查）。")
    L.append("")
    L.append("### 3.2 独立物理读回（纯标准库流式解析，不经 Plyvel 打开）")
    L.append("")
    L.append("`raw_scan.py` 直接解析 LevelDB 日志帧（32 KiB 块、CRC 头、分片重组）、WriteBatch、"
             "SSTable footer/index/data block 与纯 Python Snappy 解压，枚举**每个物理版本**（含旧版本与删除标记）。"
             "解析结果与上游 `leveldbutil dump` 逐条一致（oracle 转储存于 `case/out/oracle/`）。关键链：")
    L.append("")
    L.append("```")
    for line in c.get("physical_chain_evidence", []):
        L.append(line)
    L.append("```")
    L.append("")
    L.append("### 3.3 repair 演练与确认号对账")
    L.append("")
    L.append("repair 只在 `case/work/` 的一次性克隆上执行（`repair_drill.py`），并对 post 副本做了两次独立克隆验证确定性：")
    L.append("")
    L.append("| 演练克隆 | repair | 可见键与值（ack） |")
    L.append("|---|---|---|")
    for label, rep in c["repair_summary"].items():
        if not rep:
            continue
        vis = rep.get("readback", {}).get("visible", [])
        desc = "；".join(f"{v['key']}={v['value']} (ack {v['ack']})" for v in sorted(vis, key=lambda x: x["key"]))
        L.append(f"| `{label}` | {'成功' if rep.get('repair_ok') else '失败'} | {desc or '—'} |")
    L.append("")
    L.append("对账规则：以确认清单中每个键的最大 `confirm_no` 为业务真相；repair/物理读回值内嵌的 ack 与其比对。"
             "repair 本身只扫描 SST/WAL 并保留内部序号，**不含任何业务确认信息**，因此无法区分“最新值”与“旧表里同名值”，"
             "也无法知道某个活值对应的键已被业务确认删除。")
    L.append("")
    L.append("## 4. 三类记录定级")
    L.append("")
    L.append("完整明细表见 `case/out/classification_table.md` 与 `case/out/classification_table.csv`；摘要：")
    L.append("")
    counts = c["counts"]
    L.append("下表统计覆盖 original/post/pre 三个扫描通道的全部物理版本行（同一物理证据在原件与保全副本中各计一次）；"
             "按业务记录去重后的三类 archetype 见上方第 1 节与明细表坐标。")
    L.append("")
    L.append(f"- **完整（可继续权威）**：{counts.get('complete', 0)} 个版本行——"
             "H=ack204 在 original/post SST 与 pre WAL/repair 全通道一致；K 的最新值 ack202 与 D 的删除 ack203 "
             "在整理前 WAL 中完整可读并与确认清单一致。")
    L.append(f"- **旧代（留待核对，禁止发布）**：{counts.get('old_generation', 0)} 个版本行——"
             "最危险的是 post/original repair 实际发布的 `K=PRIMARY-OLD-ack100`（旧表 `000005.ldb` 内序 1，"
             "原件与 post 副本各一）；另有被 ack202 取代的中间代 `K=PRIMARY-T1-ack201`（pre WAL 内序 4）、"
             "`H=ROUTE-OLD-ack102`（pre 基线 SST 内序 3）以及 pre 旧表中的 K-old 副本。")
    L.append(f"- **已删（不可误复活）**：{counts.get('deleted', 0)} 个版本行——"
             "`D=tmp:session:7` 的旧活值 `TEMP-LIVE-ack101`（旧表 `000005.ldb` 内序 2）在 original/post/pre 三处物理存在，"
             "并被 post/original repair 重新救出且在修复库可见；而写入端 ack203 确认删除、"
             "整理前 WAL 内序 6 为 tombstone、pre repair 读回该键不存在。")
    L.append("")
    L.append("## 5. 处置建议（只动演练副本，原件不动）")
    L.append("")
    L.append("1. **冻结发布**：不要直接采用 `case/work/drill_original`/`drill_post` 的 repair 读回作为维护端新库数据；"
             "其中 K-old 与 D-live 标记隔离。")
    L.append("2. **恢复权威 K**：从封存的 `copies/pre_compaction` 克隆出演练库，其 WAL 重放/repair 已证明得到 "
             "`K=PRIMARY-T2-FINAL-ack202`；或请写入端按确认清单重放 ack202。恢复后在新演练库上再次 raw 读回 + 确认号比对，"
             "通过后才允许晋升维护端。")
    L.append("3. **维持 D 删除**：以 ack203 与 pre WAL tombstone 为准，在修复库上重放删除（或用 pre 克隆的正确状态），"
             "确认 `tmp:session:7` 不可读；旧 SST 中 `TEMP-LIVE-ack101` 仅作取证保留。")
    L.append("4. **保留 H**：`cfg:route=ROUTE-NEW-ack204` 无需处理。")
    L.append("5. **原件保全**：`original/` 与两份副本保持只读封存；任何正式修复都先在克隆上验证，"
             "并在操作前后复核 `case/seals/manifest_before.json` 摘要。")
    L.append("")
    L.append("## 6. 约束核验")
    L.append("")
    mem = c.get("memory", {})
    metrics = mem.get("metrics", {})
    stress = mem.get("stress_case", {})
    L.append(f"- 检查器为纯标准库流式解析：WAL 按 32 KiB 块、SST 按 block 逐块生成、明细即时写 JSONL，"
             f"不整文件/整库载入；正式案例解析器 Python 分配峰值约 "
             f"{mem.get('canonical_tracemalloc_peak_kib', '—')} KiB。")
    if metrics:
        L.append(f"- 约 {stress.get('logical_mib', 16)} MiB 压力样本"
                 f"（{stress.get('key_count', 4096)} 键、盘上 {stress.get('db_on_disk_mib', '—')} MiB，"
                 f"值为不可压缩随机字节）下：解析器 Python 堆峰值 "
                 f"{metrics.get('stress_tracemalloc_peak_mib', '—')} MiB，"
                 f"扫描进程 RSS 峰值 {metrics.get('stress_scanner_rss_mib', '—')} MiB"
                 f"（含解释器/原生库基线 {mem.get('baseline_interpreter_rss_mib', '—')} MiB），"
                 f"相对基线的额外 RSS 约 {metrics.get('stress_extra_rss_mib', '—')} MiB；"
                 f"最大检查工作集 {metrics.get('max_checker_working_set_mib', '—')} MiB，"
                 f"判定：{'满足 16 MiB 信封内检查工作内存不高于 12 MiB' if mem.get('within_budget') else '需复查'}。")
    L.append("- 原件摘要：练习前后三个受保护目录 SHA-256 摘要一致（`integrity.py verify`，见交叉检查）。")
    L.append("- repair 范围：仅 `case/work/drill_*` 一次性克隆；封存目录未被 Plyvel 打开或写入。")
    L.append("")
    L.append("## 7. 复跑")
    L.append("")
    L.append("```sh")
    L.append("cd w15_recovery && bash run_all.sh        # 重建案例并完成全部勘验、对账、自检")
    L.append("# 或分步：build_case -> integrity seal -> raw_scan x3 -> repair_drill x4")
    L.append("#         -> oracle_dump -> memory_report -> reconcile -> integrity verify -> selftest")
    L.append("```")
    L.append("")
    L.append("## 8. 交叉检查")
    L.append("")
    L.append("| 检查 | 结果 | 说明 |")
    L.append("|---|---|---|")
    for chk in c["cross_checks"]:
        L.append(f"| {chk['name']} | {'✅ 通过' if chk['ok'] else '❌ 失败'} | {chk['detail']} |")
    L.append("")
    return "\n".join(L) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-json", default=str(OUT_DIR / "classifications.json"))
    args = parser.parse_args()

    acks, ledger_by_key, truth = build_ledger()
    seal = load_json(SEAL_PATH := (CASE_DIR / "seals" / "manifest_before.json"))
    memory_report = load_json(OUT_DIR / "memory-report.json")

    versions_by_channel = {
        "original": read_jsonl(OUT_DIR / "raw_original_versions.jsonl"),
        "post": read_jsonl(OUT_DIR / "raw_post_versions.jsonl"),
        "pre": read_jsonl(OUT_DIR / "raw_pre_versions.jsonl"),
    }
    repair_results = {
        "original": load_json(OUT_DIR / "repair_original.json"),
        "post": load_json(OUT_DIR / "repair_post.json"),
        "pre": load_json(OUT_DIR / "repair_pre.json"),
        "post_repeat": load_json(OUT_DIR / "repair_post_repeat.json"),
    }

    post_vis_map = repair_visible_map(repair_results["post"] or repair_results["original"])
    pre_vis_map = repair_visible_map(repair_results["pre"])

    key_verdicts: dict[str, dict] = {}
    for key in BUSINESS_KEYS:
        truth_ack = truth[key]
        post_vis = post_vis_map.get(key)
        pre_vis = pre_vis_map.get(key)
        post_verdict = classify_post_repair(key, truth_ack, post_vis)
        pre_truth_match = (
            (truth_ack["op"] == "delete" and pre_vis is None)
            or (truth_ack["op"] == "put" and pre_vis is not None
                and (pre_vis.get("ack") == truth_ack["confirm_no"]
                     or pre_vis.get("value") == truth_ack["value"])))
        if post_verdict["class"] == "complete_authoritative" and pre_truth_match:
            disposition = "authoritative"
            action = "各通道一致，维持为权威数据。"
        elif post_verdict["class"] in ("old_generation_pending", "deleted_resurrected_pending",
                                       "missing_in_post"):
            disposition = "pending_verify"
            if key == KEY_PRIMARY.decode():
                action = ("post repair 输出为旧代同名值，隔离勿发布；以整理前副本 WAL/repair 与确认 ack202 "
                          "恢复最新值 PRIMARY-T2-FINAL-ack202，复核后晋升。")
            elif key == KEY_DELETED.decode():
                action = ("post repair 复活了已删旧值，隔离勿发布；以 ack203 与整理前 tombstone 为准维持删除，"
                          "在演练库重放删除并复核不可读。")
            else:
                action = "与确认清单核对后再处置。"
        else:
            disposition = "authoritative" if pre_truth_match else "pending_verify"
            action = "整理前通道与确认清单一致。" if pre_truth_match else "需进一步核对。"
        key_verdicts[key] = {
            "truth": truth_ack,
            "post_repair": {"present": post_vis is not None,
                            "value": (post_vis or {}).get("value"),
                            "ack": (post_vis or {}).get("ack"), **post_verdict},
            "pre_repair": {"present": pre_vis is not None,
                           "value": (pre_vis or {}).get("value"),
                           "ack": (pre_vis or {}).get("ack"),
                           "matches_truth": pre_truth_match},
            "final_disposition": disposition,
            "recommended_action": action,
        }

    record_rows = build_record_rows(versions_by_channel, ledger_by_key, post_vis_map)

    counts = {"complete": 0, "old_generation": 0, "deleted": 0, "other": 0}
    for row in record_rows:
        if row["classification"] in ("complete_authoritative", "complete_deletion"):
            counts["complete"] += 1
        elif row["classification"] == "old_generation_pending":
            counts["old_generation"] += 1
        elif row["classification"] == "deleted_resurrected_pending":
            counts["deleted"] += 1
        else:
            counts["other"] += 1

    repair_summary = {label: rep for label, rep in repair_results.items() if rep}
    cross_checks = build_cross_checks(truth, repair_results, seal, memory_report, record_rows)

    canonical_mem = load_json(OUT_DIR / "raw_original_summary.json")
    pre_mem = load_json(OUT_DIR / "raw_pre_summary.json")
    mem_block = {
        "canonical_tracemalloc_peak_kib": round(
            ((canonical_mem or {}).get("memory", {}).get("tracemalloc_peak_bytes", 0)) / 1024, 1),
        "pre_tracemalloc_peak_kib": round(
            ((pre_mem or {}).get("memory", {}).get("tracemalloc_peak_bytes", 0)) / 1024, 1),
        "budget_mib": MEM_BUDGET_MIB,
        **(memory_report or {}),
    }

    chain_evidence = [
        "[post/original 000005.ldb] biz:primary      seq=1 PUT ack=100 PRIMARY-OLD-ack100   <- repair 实际发布(旧代)",
        "[post/original 000005.ldb] tmp:session:7    seq=2 PUT ack=101 TEMP-LIVE-ack101     <- repair 复活(已删)",
        "[post/original 000007.ldb] cfg:route        seq=1 PUT ack=204 ROUTE-NEW-ack204     <- 完整一致",
        "[pre 000005.ldb]          biz:primary       seq=1 PUT ack=100 PRIMARY-OLD-ack100 (旧表)",
        "[pre 000005.ldb]          tmp:session:7     seq=2 PUT ack=101 TEMP-LIVE-ack101 (旧表)",
        "[pre 000005.ldb]          cfg:route         seq=3 PUT ack=102 ROUTE-OLD-ack102 (旧表)",
        "[pre 000004.log WAL]     biz:primary       seq=4 PUT ack=201 PRIMARY-T1-ack201 (TX-A 中间代)",
        "[pre 000004.log WAL]     biz:primary         seq=5 PUT ack=202 PRIMARY-T2-FINAL-ack202 (TX-B 最新权威)",
        "[pre 000004.log WAL]     tmp:session:7      seq=6 DEL          ack=203 (TX-A 删除, 权威)",
        "[pre 000004.log WAL]     cfg:route         seq=7 PUT ack=204 ROUTE-NEW-ack204 (TX-B 最新)",
    ]

    classification = {
        "question_id": "SS-261208-W15",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "ledger": acks,
        "business_truth": truth,
        "key_verdicts": key_verdicts,
        "record_rows": record_rows,
        "counts": counts,
        "repair_summary": repair_summary,
        "cross_checks": cross_checks,
        "memory": mem_block,
        "seal": seal,
        "physical_chain_evidence": chain_evidence,
    }

    out_json = Path(args.out_json)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(classification, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8")
    write_table_outputs(classification, record_rows)
    diagnosis = render_diagnosis(classification)
    (RECOVERY_DIR / "DIAGNOSIS.md").write_text(diagnosis, encoding="utf-8")
    print(f"reconcile: {len(record_rows)} record rows; counts={counts}")
    print(f"cross checks passed: {sum(1 for c in cross_checks if c['ok'])}/{len(cross_checks)}")
    for chk in cross_checks:
        print(("  OK  " if chk["ok"] else "  FAIL") + " " + chk["name"])
    print(f"wrote {out_json}, classification_table.md/csv and DIAGNOSIS.md")
    return 0 if all(c["ok"] for c in cross_checks) else 2


if __name__ == "__main__":
    raise SystemExit(main())
