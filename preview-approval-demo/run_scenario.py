#!/usr/bin/env python3
"""Acceptance scenario for FB-20261203-WORK-57134.

任务：本地预览先选择要检查的归档成员，安全审批核对最终展开的成员集；
为现有选择入口 ``SevenZipFile.extract(targets=...)`` 增加可选 ``approval``
批准门，目录先展开为具体成员，再交给 ``WriterFactory``；普通单文件选择
保持可用。

本驱动用临时归档准备 3 个普通根成员和 1 个显式目录 ``docs/``（含 2 个
成员文件），端到端运行四个用例，并把验收者需要的三类结果落盘到
``evidence/``：

1. ``writers_opened``      —— 每个用例中 RecordingFactory 实际 ``create``
   （即真正开启）的 writer 名称、顺序与关闭事件；
2. ``preview_content``     —— 预览经工厂拿到的成员内容（文本 + sha256），
   实际字节另存到 ``evidence/opened/``；
3. ``approval_rejection_state`` —— 审批整组拒绝时的异常、展开/拒绝集合、
   已开启 writer 数、产物、磁盘状态、归档目录，以及同一归档句柄随后
   普通单文件选择仍成功的证据。

任一机器校验失败时进程以退出码 1 结束。
"""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEMO_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parent
# 允许用任意 Python 解释器直接运行：优先加载本仓库已修改的 py7zr 源码。
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import py7zr  # noqa: E402
from py7zr import ApprovalDenied, Py7zIO, WriterFactory  # noqa: E402

QUESTION_ID = "FB-20261203-WORK-57134"

ROOT_MEMBERS: dict[str, str] = {
    "README.md": "本地预览审批演示归档\n" "本文件是根目录普通成员 README.md 的固定内容。\n",
    "overview.txt": "overview: 三个普通根成员之一，用于单文件预览对照。\n",
    "numbers.csv": "id,name\n1,alpha\n2,beta\n3,gamma\n",
}
DOC_MEMBERS: dict[str, str] = {
    "docs/guide.txt": "docs/guide.txt：目录 docs 下可被批准预览的指南成员。\n",
    "docs/private.txt": "docs/private.txt：目录展开后出现、但不在本次批准范围内的受限成员。\n",
}
ARCHIVE_ORDER = ["README.md", "overview.txt", "numbers.csv", "docs", "docs/guide.txt", "docs/private.txt"]
DOC_EXPANDED = ["docs", "docs/guide.txt", "docs/private.txt"]
DOC_WRITABLE = ["docs/guide.txt", "docs/private.txt"]
ALL_CONTENT = {**ROOT_MEMBERS, **DOC_MEMBERS}

EVIDENCE_DIR = DEMO_DIR / "evidence"
ARCHIVE_EVIDENCE_DIR = EVIDENCE_DIR / "archives"
CASES_DIR = EVIDENCE_DIR / "cases"
OPENED_DIR = EVIDENCE_DIR / "opened"
REJECT_STATE_DIR = EVIDENCE_DIR / "reject-state"
DISK_SINGLE_DIR = EVIDENCE_DIR / "disk-single"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class Transcript:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def log(self, message: str = "") -> None:
        print(message, flush=True)
        self.lines.append(message)

    def section(self, title: str) -> None:
        line = "=" * 72
        self.log()
        self.log(line)
        self.log(f"  {title}")
        self.log(line)

    def save(self, path: Path) -> None:
        path.write_text("\n".join(self.lines) + "\n", encoding="utf-8")


class RecordIO(Py7zIO):
    """In-memory Py7zIO that records writes and forwards bytes to a BytesIO."""

    def __init__(self, filename: str, factory: "RecordingFactory") -> None:
        self.filename = filename
        self._factory = factory
        self._buffer = io.BytesIO()
        self.write_chunks = 0
        self.closed = False

    def write(self, s: bytes | bytearray) -> int:
        self.write_chunks += 1
        return self._buffer.write(s)

    def read(self, size: int | None = None) -> bytes:
        return self._buffer.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._buffer.seek(offset, whence)

    def flush(self) -> None:
        self._buffer.flush()

    def size(self) -> int:
        return len(self._buffer.getvalue())

    def close(self) -> None:
        self.closed = True
        payload = self._buffer.getvalue()
        self._factory.record_close(self.filename, len(payload), self.write_chunks)
        self._buffer.seek(0)


class RecordingFactory(WriterFactory):
    """WriterFactory spy: every ``create`` is a writer actually opened."""

    def __init__(self, label: str) -> None:
        self.label = label
        self.events: list[dict[str, Any]] = []
        self.products: dict[str, RecordIO] = {}
        self._sequence = 0

    def create(self, filename: str) -> Py7zIO:
        self._sequence += 1
        self.events.append(
            {
                "event": "writer_opened",
                "sequence": self._sequence,
                "member": filename,
                "factory": self.label,
                "utc": utc_now(),
            }
        )
        product = RecordIO(filename, self)
        self.products[filename] = product
        return product

    def record_close(self, filename: str, size_bytes: int, write_chunks: int) -> None:
        self.events.append(
            {
                "event": "writer_closed",
                "member": filename,
                "factory": self.label,
                "size_bytes": size_bytes,
                "write_chunks": write_chunks,
                "utc": utc_now(),
            }
        )

    def opened_names(self) -> list[str]:
        return [event["member"] for event in self.events if event["event"] == "writer_opened"]

    @property
    def create_count(self) -> int:
        return sum(1 for event in self.events if event["event"] == "writer_opened")


class RecordingApprover:
    """Approval gate that records the final expanded set it is asked to check."""

    def __init__(self, label: str, decision: Any, factory: RecordingFactory | None = None) -> None:
        self.label = label
        self.decision = decision
        self.factory = factory
        self.calls: list[dict[str, Any]] = []

    def __call__(self, expanded_names: list[str]) -> Any:
        call_record = {
            "approver": self.label,
            "utc": utc_now(),
            "final_expanded_write_set": list(expanded_names),
            "factory_writers_already_opened_at_decision": (self.factory.create_count if self.factory is not None else None),
        }
        verdict = self.decision(list(expanded_names))
        call_record["verdict"] = list(verdict) if isinstance(verdict, (list, set, tuple)) else verdict
        self.calls.append(call_record)
        return verdict


class CheckCollector:
    def __init__(self, transcript: Transcript) -> None:
        self.transcript = transcript
        self.checks: list[dict[str, Any]] = []

    def check(
        self,
        check_id: str,
        description: str,
        expected: Any,
        actual: Any,
        *,
        pass_predicate: Any = None,
    ) -> bool:
        passed = bool(pass_predicate(actual)) if pass_predicate is not None else actual == expected
        record = {
            "id": check_id,
            "description": description,
            "expected": expected,
            "actual": actual,
            "pass": passed,
        }
        self.checks.append(record)
        status = "PASS" if passed else "FAIL"
        self.transcript.log(f"  [{status}] {check_id}: {description}")
        if not passed:
            self.transcript.log(f"      expected={json.dumps(expected, ensure_ascii=False)}")
            self.transcript.log(f"      actual=  {json.dumps(actual, ensure_ascii=False)}")
        return passed


def prepare_archive(transcript: Transcript) -> tuple[Path, Path, str]:
    """Build the temporary archive (3 plain members + one directory)."""
    temp_root = Path(tempfile.mkdtemp(prefix="py7zr-preview-approval-"))
    transcript.log(f"临时工作目录: {temp_root}")
    docs_stage = temp_root / "docs-stage"
    docs_stage.mkdir(parents=True)
    for arcname, content in DOC_MEMBERS.items():
        (docs_stage / Path(arcname).name).write_text(content, encoding="utf-8")
    temp_archive = temp_root / "preview-members.7z"
    with py7zr.SevenZipFile(temp_archive, "w") as archive:
        for arcname, content in ROOT_MEMBERS.items():
            archive.writestr(content, arcname)
        archive.writeall(docs_stage, "docs")
    archive_bytes = temp_archive.read_bytes()
    ARCHIVE_EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    evidence_archive = ARCHIVE_EVIDENCE_DIR / "preview-members.7z"
    shutil.copyfile(temp_archive, evidence_archive)
    transcript.log(f"临时归档: {temp_archive} ({len(archive_bytes)} bytes)")
    transcript.log(f"证据副本: {evidence_archive}")
    return temp_archive, evidence_archive, sha256_bytes(archive_bytes)


def build_catalog(archive_path: Path) -> dict[str, Any]:
    with py7zr.SevenZipFile(archive_path) as archive:
        members = []
        for member in archive.files:
            entry: dict[str, Any] = {
                "name": member.filename,
                "is_directory": bool(member.is_directory),
                "is_file": bool(member.is_file),
                "is_symlink": bool(member.is_symlink),
                "uncompressed_size": member.uncompressed,
            }
            if member.filename in ALL_CONTENT:
                entry["content_sha256"] = sha256_text(ALL_CONTENT[member.filename])
                entry["content_bytes"] = len(ALL_CONTENT[member.filename].encode("utf-8"))
            members.append(entry)
        return {"member_count": len(members), "members": members, "names": archive.namelist()}


def save_preview_bytes(case_id: str, member: str, data: bytes) -> str:
    OPENED_DIR.mkdir(parents=True, exist_ok=True)
    safe = member.replace("/", "__")
    out_path = OPENED_DIR / f"{case_id}__{safe}"
    out_path.write_bytes(data)
    return str(out_path.relative_to(DEMO_DIR))


def content_evidence(factory: RecordingFactory, case_id: str) -> list[dict[str, Any]]:
    items = []
    for name in factory.opened_names():
        product = factory.products[name]
        data = product.read()
        saved_to = save_preview_bytes(case_id, name, data)
        items.append(
            {
                "case": case_id,
                "member": name,
                "text_utf8": data.decode("utf-8", errors="replace"),
                "sha256": sha256_bytes(data),
                "size_bytes": len(data),
                "io_closed": product.closed,
                "write_chunks": product.write_chunks,
                "saved_bytes_path": saved_to,
            }
        )
    return items


def main() -> int:
    transcript = Transcript()
    checks = CheckCollector(transcript)
    transcript.section(f"{QUESTION_ID} 预览选择 + 可选批准 + WriterFactory 交接 验收场景")
    transcript.log(f"py7zr version: {py7zr.__version__}")
    transcript.log(f"python: {sys.version.split()[0]}")
    transcript.log(f"demo dir: {DEMO_DIR}")

    # 每次运行清空并重建证据目录，保证证据与本次运行一致。
    if EVIDENCE_DIR.exists():
        shutil.rmtree(EVIDENCE_DIR)
    ARCHIVE_EVIDENCE_DIR.mkdir(parents=True)
    CASES_DIR.mkdir(parents=True)
    OPENED_DIR.mkdir(parents=True)
    REJECT_STATE_DIR.mkdir(parents=True)

    temp_archive, evidence_archive, container_sha256 = prepare_archive(transcript)

    catalog = build_catalog(evidence_archive)
    write_json(
        EVIDENCE_DIR / "archive-catalog.json",
        {
            "schema": "pap.archive-catalog/1",
            "question_id": QUESTION_ID,
            "generated_at_utc": utc_now(),
            "archive_evidence_path": str(evidence_archive.relative_to(DEMO_DIR)),
            "archive_temp_path": str(temp_archive),
            "container_sha256": container_sha256,
            **catalog,
        },
    )
    checks.check(
        "archive-layout",
        "临时归档包含 3 个普通根成员和 1 个显式目录 docs（共 6 个成员条目）",
        ARCHIVE_ORDER,
        catalog["names"],
    )
    directory_entries = [m["name"] for m in catalog["members"] if m["is_directory"]]
    checks.check(
        "archive-single-directory",
        "归档中恰好有一个目录成员，名为 docs",
        ["docs"],
        directory_entries,
    )
    for name, content in ROOT_MEMBERS.items():
        actual = next(m.get("content_sha256") for m in catalog["members"] if m["name"] == name)
        checks.check(
            f"archive-root-content-{name}",
            f"普通根成员 {name} 的内容指纹与夹具一致",
            sha256_text(content),
            actual,
        )

    # ---- 选择阶段：目录目标先展开为最终成员集 ----
    transcript.section("Phase 1 · 选择入口展开目录（expand_targets）")
    with py7zr.SevenZipFile(evidence_archive) as archive:
        expanded_full = archive.expand_targets(targets=["docs"], recursive=True)
    selection_plan = {
        "schema": "pap.selection-plan/1",
        "question_id": QUESTION_ID,
        "generated_at_utc": utc_now(),
        "requested_targets": ["docs"],
        "recursive": True,
        "expanded_members_including_directory": expanded_full,
        "final_writer_bound_set": DOC_WRITABLE,
        "note": "目录目标 docs 经正常目录展开得到 docs 目录条目及其全部后代文件；"
        "WriterFactory 只为常规文件/链接创建 writer，故批准门收到的最终写入集合为 DOC_WRITABLE。",
    }
    write_json(EVIDENCE_DIR / "selection-plan.json", selection_plan)
    transcript.log("请求目标: ['docs'] (recursive=True)")
    transcript.log(f"展开成员集(含目录条目): {expanded_full}")
    transcript.log(f"最终交给 WriterFactory 的写入集合: {DOC_WRITABLE}")
    checks.check("selection-directory-expansion", "目录选择展开为 docs + 两个后代成员", DOC_EXPANDED, expanded_full)

    writers_opened: list[dict[str, Any]] = []
    preview_content: list[dict[str, Any]] = []
    case_records: dict[str, Any] = {}

    # ---- Case A：批准最终展开集（全部获准）→ 预览 ----
    transcript.section("Case A · 目录展开集全部批准 → 工厂预览")
    factory_a = RecordingFactory("case-A")
    approver_a = RecordingApprover("reviewer-full-approve", lambda names: True, factory_a)
    case_a_started = utc_now()
    with py7zr.SevenZipFile(evidence_archive) as archive:
        archive.extract(
            targets=["docs"],
            recursive=True,
            approval=approver_a,
            factory=factory_a,
        )
    case_a_content = content_evidence(factory_a, "A")
    preview_content.extend(case_a_content)
    writers_opened.extend({"case": "A", **event} for event in factory_a.events if event["event"] == "writer_opened")
    case_a = {
        "case_id": "A-full-approval-directory-preview",
        "started_at_utc": case_a_started,
        "approver_calls": approver_a.calls,
        "factory_events": factory_a.events,
        "writers_opened": factory_a.opened_names(),
        "preview_content": case_a_content,
    }
    write_json(CASES_DIR / "A-full-approval.json", case_a)
    case_records["A"] = case_a
    transcript.log(f"批准门收到的最终集合: {approver_a.calls[0]['final_expanded_write_set']}")
    transcript.log(f"批准决策: {approver_a.calls[0]['verdict']}")
    transcript.log(f"实际开启的 writer: {factory_a.opened_names()}")
    for item in case_a_content:
        transcript.log(f"  预览内容 {item['member']}: {item['text_utf8'].strip()!r} sha256={item['sha256'][:16]}…")
    checks.check(
        "A-gate-receives-final-set",
        "Case A 批准门核对的是目录展开后的最终写入集合",
        DOC_WRITABLE,
        approver_a.calls[0]["final_expanded_write_set"],
    )
    checks.check(
        "A-approval-before-writer",
        "Case A 批准决策时刻尚未开启任何 writer（批准先于 WriterFactory 创建）",
        0,
        approver_a.calls[0]["factory_writers_already_opened_at_decision"],
    )
    checks.check(
        "A-writers-opened", "Case A 实际开启的 writer 恰为两个目录成员（按归档顺序）", DOC_WRITABLE, factory_a.opened_names()
    )
    checks.check(
        "A-writers-closed",
        "Case A 每个 writer 完成后均被关闭，且关闭顺序与开启一致",
        DOC_WRITABLE,
        [e["member"] for e in factory_a.events if e["event"] == "writer_closed"],
    )
    for name in DOC_WRITABLE:
        item = next(c for c in case_a_content if c["member"] == name)
        checks.check(
            f"A-preview-content-{name}",
            f"Case A 预览拿到 {name} 的完整内容且指纹一致",
            sha256_text(DOC_MEMBERS[name]),
            item["sha256"],
        )

    # ---- Case B：批准目录，但其中一个实际成员未获准（部分批准）----
    transcript.section("Case B · 批准目录但展开成员 docs/private.txt 未获准")
    factory_b = RecordingFactory("case-B")

    def approve_guide_only(names: list[str]) -> list[str]:
        # 审批策略：本次预览只授权 docs/guide.txt；目录展开出的
        # docs/private.txt 不在批准清单内。
        return ["docs/guide.txt"]

    approver_b = RecordingApprover("reviewer-scope-guide-only", approve_guide_only, factory_b)
    with py7zr.SevenZipFile(evidence_archive) as archive:
        archive.extract(
            targets=["docs"],
            recursive=True,
            approval=approver_b,
            factory=factory_b,
        )
        guide_member = next(m for m in archive.files if m.filename == "docs/guide.txt")
        private_member = next(m for m in archive.files if m.filename == "docs/private.txt")
        guide_registration = type(archive.worker.target_filepath[guide_member.id]).__name__
        private_registration = archive.worker.target_filepath[private_member.id]
    case_b_content = content_evidence(factory_b, "B")
    preview_content.extend(case_b_content)
    writers_opened.extend({"case": "B", **event} for event in factory_b.events if event["event"] == "writer_opened")
    case_b = {
        "case_id": "B-partial-denial-one-expanded-member",
        "approver_calls": approver_b.calls,
        "factory_events": factory_b.events,
        "writers_opened": factory_b.opened_names(),
        "writers_never_opened": ["docs/private.txt"],
        "worker_registration": {
            "docs/guide.txt": guide_registration,
            "docs/private.txt": None if private_registration is None else type(private_registration).__name__,
        },
        "preview_content": case_b_content,
    }
    write_json(CASES_DIR / "B-partial-denial.json", case_b)
    case_records["B"] = case_b
    transcript.log(f"批准门核对集合: {approver_b.calls[0]['final_expanded_write_set']}")
    transcript.log(f"批准返回的授权子集: {approver_b.calls[0]['verdict']}")
    transcript.log(f"实际开启的 writer: {factory_b.opened_names()}")
    transcript.log(
        "docs/private.txt 的 worker 登记: "
        f"{case_b['worker_registration']['docs/private.txt']}（None=无目标，writer 不会创建）"
    )
    checks.check(
        "B-gate-receives-expanded-set",
        "Case B 批准门同样先看到完整展开集（含被拒成员）",
        DOC_WRITABLE,
        approver_b.calls[0]["final_expanded_write_set"],
    )
    checks.check(
        "B-approved-subset-writers",
        "Case B 计数证明只有获准的 docs/guide.txt 开启了 writer（数量=1）",
        ["docs/guide.txt"],
        factory_b.opened_names(),
    )
    checks.check(
        "B-withheld-writer-never-opened",
        "Case B 未获准的 docs/private.txt 没有工厂产物且 worker 登记为 None",
        {"created": False, "product": False, "registration_none": True},
        {
            "created": "docs/private.txt" in factory_b.opened_names(),
            "product": "docs/private.txt" in factory_b.products,
            "registration_none": private_registration is None,
        },
    )
    checks.check(
        "B-approved-content",
        "Case B 获准成员 docs/guide.txt 的预览内容正确",
        sha256_text(DOC_MEMBERS["docs/guide.txt"]),
        case_b_content[0]["sha256"] if case_b_content else None,
    )

    # ---- Case C：审批整组拒绝 → 剩余状态 → 同一归档单文件仍可用 ----
    transcript.section("Case C · 审批拒绝（False）→ 剩余状态与单文件复用")
    factory_c = RecordingFactory("case-C-rejected")
    factory_c_followup = RecordingFactory("case-C-followup-single")
    reject_output = REJECT_STATE_DIR / "extracted"
    names_before: list[str] = []
    rejection_record: dict[str, Any] = {}
    with py7zr.SevenZipFile(evidence_archive) as archive:
        names_before = list(archive.namelist())
        approver_c = RecordingApprover("reviewer-deny-unexpected-member", lambda names: False, factory_c)
        try:
            archive.extract(
                path=reject_output,
                targets=["docs"],
                recursive=True,
                approval=approver_c,
                factory=factory_c,
            )
            rejection_record["raised"] = False
        except ApprovalDenied as denied:
            rejection_record = {
                "raised": True,
                "exception_type": type(denied).__name__,
                "message": str(denied),
                "requested_targets": denied.requested_targets,
                "final_expanded_set": denied.expanded,
                "denied_members": denied.denied,
                "reason": denied.reason,
                "approver_calls": approver_c.calls,
            }
        names_after = list(archive.namelist())

        # 拒绝后在同一个归档句柄上做正常单文件选择（无批准）。
        archive.extract(targets=["README.md"], factory=factory_c_followup)
    followup_content = content_evidence(factory_c_followup, "C-followup")
    preview_content.extend(followup_content)
    writers_opened.extend(
        {"case": "C-followup", **event} for event in factory_c_followup.events if event["event"] == "writer_opened"
    )

    reject_state_listing = sorted(p.name for p in REJECT_STATE_DIR.iterdir())
    rejection_state = {
        "case_id": "C-full-rejection-remaining-state",
        "decision": "deny",
        "rejection": rejection_record,
        "writers_opened_after_rejection": factory_c.opened_names(),
        "writers_opened_count": factory_c.create_count,
        "factory_products": sorted(factory_c.products.keys()),
        "factory_events": factory_c.events,
        "output_path_requested": str(reject_output.relative_to(DEMO_DIR)),
        "output_path_exists_after_rejection": reject_output.exists(),
        "reject_state_dir_listing": reject_state_listing,
        "archive_catalog_before": names_before,
        "archive_catalog_after": names_after,
        "catalog_unchanged": names_before == names_after == ARCHIVE_ORDER,
        "same_handle_followup_single_file": {
            "target": "README.md",
            "writers_opened": factory_c_followup.opened_names(),
            "preview_content": followup_content,
        },
    }
    write_json(CASES_DIR / "C-rejection-state.json", rejection_state)
    case_records["C"] = rejection_state
    transcript.log(f"抛出异常: {rejection_record.get('exception_type')}")
    transcript.log(f"异常携带展开集: {rejection_record.get('final_expanded_set')}")
    transcript.log(f"拒绝后实际开启 writer 数: {factory_c.create_count} -> {factory_c.opened_names()}")
    transcript.log(f"请求的磁盘输出目录存在? {reject_output.exists()}（批准先于建目录）")
    transcript.log(f"拒绝观察目录内容: {reject_state_listing}")
    transcript.log(f"归档目录不变: {rejection_state['catalog_unchanged']}")
    transcript.log(
        f"同一归档句柄随后单文件 README.md: writers={factory_c_followup.opened_names()} "
        f"sha256={followup_content[0]['sha256'][:16]}…"
    )
    checks.check(
        "C-raises-approval-denied",
        "整组拒绝时抛出 ApprovalDenied 且携带最终展开/拒绝集合",
        True,
        rejection_record.get("raised") is True
        and rejection_record.get("exception_type") == "ApprovalDenied"
        and rejection_record.get("final_expanded_set") == DOC_WRITABLE
        and rejection_record.get("denied_members") == DOC_WRITABLE,
        pass_predicate=lambda actual: bool(actual),
    )
    checks.check("C-no-writer-opened", "审批拒绝后没有任何 writer 被开启", [], factory_c.opened_names())
    checks.check("C-no-factory-products", "拒绝后工厂没有任何产物", [], sorted(factory_c.products.keys()))
    checks.check(
        "C-no-output-directory",
        "审批在创建输出目录之前失败，请求的提取目录不存在",
        False,
        reject_output.exists(),
    )
    checks.check("C-catalog-unchanged", "拒绝前后归档成员目录保持不变", True, rejection_state["catalog_unchanged"])
    checks.check(
        "C-followup-single-file-still-works",
        "拒绝后同一归档句柄的普通单文件选择仍成功且内容正确",
        {"writers": ["README.md"], "sha256": sha256_text(ROOT_MEMBERS["README.md"])},
        {
            "writers": factory_c_followup.opened_names(),
            "sha256": followup_content[0]["sha256"] if followup_content else None,
        },
    )

    # ---- Case D：无批准的普通单文件选择（兼容性对照，内存 + 磁盘）----
    transcript.section("Case D · 无批准的普通单文件选择（向后兼容对照）")
    factory_d = RecordingFactory("case-D-single")
    with py7zr.SevenZipFile(evidence_archive) as archive:
        archive.extract(targets=["overview.txt"], factory=factory_d)
    case_d_content = content_evidence(factory_d, "D")
    preview_content.extend(case_d_content)
    writers_opened.extend({"case": "D", **event} for event in factory_d.events if event["event"] == "writer_opened")

    disk_file = DISK_SINGLE_DIR / "numbers.csv"
    with py7zr.SevenZipFile(evidence_archive) as archive:
        archive.extract(path=DISK_SINGLE_DIR, targets=["numbers.csv"])
    disk_bytes = disk_file.read_bytes()
    case_d = {
        "case_id": "D-plain-single-file-compatibility",
        "memory_preview": {"writers_opened": factory_d.opened_names(), "content": case_d_content},
        "disk_single_file": {
            "path": str(disk_file.relative_to(DEMO_DIR)),
            "sha256": sha256_bytes(disk_bytes),
            "bytes": len(disk_bytes),
        },
    }
    write_json(CASES_DIR / "D-plain-single-file.json", case_d)
    case_records["D"] = case_d
    transcript.log(f"内存单文件预览 writers: {factory_d.opened_names()} 内容={case_d_content[0]['text_utf8'].strip()!r}")
    transcript.log(f"磁盘单文件提取: {disk_file.relative_to(DEMO_DIR)} sha256={sha256_bytes(disk_bytes)[:16]}…")
    checks.check(
        "D-memory-single-writer", "不带批准的普通单文件内存选择仍只开启该 writer", ["overview.txt"], factory_d.opened_names()
    )
    checks.check(
        "D-memory-single-content",
        "普通单文件预览内容正确",
        sha256_text(ROOT_MEMBERS["overview.txt"]),
        case_d_content[0]["sha256"],
    )
    checks.check(
        "D-disk-single-content",
        "普通单文件磁盘提取字节正确",
        sha256_text(ROOT_MEMBERS["numbers.csv"]),
        sha256_bytes(disk_bytes),
    )

    # ---- 汇总验收者需要的三类结果 ----
    preview_results = {
        "schema": "pap.preview-results/1",
        "question_id": QUESTION_ID,
        "generated_at_utc": utc_now(),
        "archive": {
            "evidence_path": str(evidence_archive.relative_to(DEMO_DIR)),
            "temp_path": str(temp_archive),
            "container_sha256": container_sha256,
            "members": catalog["names"],
        },
        "writers_opened": writers_opened,
        "preview_content": preview_content,
        "approval_rejection_state": rejection_state,
        "cases_index": {
            "A": "cases/A-full-approval.json",
            "B": "cases/B-partial-denial.json",
            "C": "cases/C-rejection-state.json",
            "D": "cases/D-plain-single-file.json",
        },
    }
    write_json(EVIDENCE_DIR / "preview-results.json", preview_results)

    passed = sum(1 for check in checks.checks if check["pass"])
    failed = len(checks.checks) - passed
    verdict = {
        "schema": "pap.scenario-verdict/1",
        "question_id": QUESTION_ID,
        "title": "校验通过的成员集与实际选择绑定",
        "generated_at_utc": utc_now(),
        "overall_pass": failed == 0,
        "check_count": len(checks.checks),
        "passed_count": passed,
        "failed_count": failed,
        "checks": checks.checks,
        "deliverables": {
            "archive_catalog": "preview-approval-demo/evidence/archive-catalog.json",
            "selection_plan": "preview-approval-demo/evidence/selection-plan.json",
            "preview_results": "preview-approval-demo/evidence/preview-results.json",
            "case_A": "preview-approval-demo/evidence/cases/A-full-approval.json",
            "case_B": "preview-approval-demo/evidence/cases/B-partial-denial.json",
            "case_C_rejection_state": "preview-approval-demo/evidence/cases/C-rejection-state.json",
            "case_D": "preview-approval-demo/evidence/cases/D-plain-single-file.json",
            "opened_bytes_dir": "preview-approval-demo/evidence/opened/",
            "transcript": "preview-approval-demo/evidence/run-transcript.txt",
        },
    }
    write_json(EVIDENCE_DIR / "scenario-verdict.json", verdict)

    transcript.section("结论")
    transcript.log(f"VERDICT: {'PASS' if verdict['overall_pass'] else 'FAIL'} ({passed}/{len(checks.checks)} checks passed)")
    transcript.log("三类交付证据：")
    transcript.log("  实际开启过的 writer -> preview-approval-demo/evidence/preview-results.json#writers_opened")
    transcript.log("  预览拿到的内容     -> preview-approval-demo/evidence/preview-results.json#preview_content")
    transcript.log("  审批拒绝剩余状态   -> preview-approval-demo/evidence/preview-results.json#approval_rejection_state")
    transcript.log("完整校验清单         -> preview-approval-demo/evidence/scenario-verdict.json")
    transcript.save(EVIDENCE_DIR / "run-transcript.txt")
    return 0 if verdict["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
