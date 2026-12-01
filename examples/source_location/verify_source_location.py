#!/usr/bin/env python3
"""可复核的 Mako 来源定位演练。

场景（对应任务验收描述）：

1. 三个本地模板先编译并预热，预编译模块写入 ``modules/`` 缓存：
   ``shell.mako`` 是继承骨架（定义 content 块）；``preview.mako``
   是主模板，继承 shell 并在继承出来的 content 块中嵌套 include
   ``panel.mako``，真正抛错的是该继承块里的 raise；``panel.mako``
   是被包含片段。
2. 更新同名主模板 ``preview.mako`` 并把时间戳调到未来：
   - 运行失败轮：新版把抛出语句移动到别的行并更换标记；应用仍持有
     预热的旧编译 Template 继续渲染旧结果；另一条加载路径重新编译
     同名 URI，覆盖确定性模块路径与进程内注册表键。
   - 编译失败轮：新版放入非法控制语句，触发 SyntaxException。
3. 应用通过 ``TemplateLookup(error_handler=...)`` 注册一个正常的自定义
   错误页 ``error_page.mako``，公开诊断只使用 RichTraceback 的结构化
   来源定位；原始异常链完整保留在应用本地日志中。
4. 用三路证据互相核对：生成代码的错误位置与 line_map、真正触发的模板
   原文快照（及磁盘替换后的新文件）、两条公开输出路线（框架内置文本
   诊断 ``text_error_template`` 与应用自定义错误页）。

运行：

    .venv/bin/python examples/source_location/verify_source_location.py

退出码 0 表示全部核对通过。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mako import exceptions  # noqa: E402
from mako.exceptions import RichTraceback  # noqa: E402
from mako.exceptions import text_error_template  # noqa: E402
from mako.lookup import TemplateLookup  # noqa: E402
from mako.template import ModuleInfo  # noqa: E402
from mako.template import Template  # noqa: E402
from mako.util import FastEncodingBuffer  # noqa: E402

TEMPLATES_SRC = HERE / "templates"
REPLACED_SRC = HERE / "replaced"
ERROR_PAGE_SRC = HERE / "error_page.mako"

PREVIEW_URI = "preview.mako"
OLD_MARKER = "OLD-COMPILED-VERSION-BOOM"
NEW_MARKER = "NEW-FILE-VERSION-BOOM"
BAD_FRAGMENT = "trigger_runtime +* 1"


class CheckReport:
    """Collects named cross-checks and prints an audit trail."""

    def __init__(self):
        self.checks = []

    def log(self, message=""):
        print(message)

    def check(self, name, condition, detail=""):
        ok = bool(condition)
        self.checks.append((name, ok))
        if ok:
            self.log("  [PASS] %s" % name)
        else:
            self.log("  [FAIL] %s -- %s" % (name, detail))
        return ok

    @property
    def passed(self):
        return all(ok for _name, ok in self.checks)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def marker_line(text, marker):
    for index, line in enumerate(text.splitlines(), start=1):
        if marker in line:
            return index
    return None


def dump_artifacts(workdir, artifacts):
    """Persist the diagnostic outputs for manual cross-review."""

    out_dir = Path(workdir) / "artifacts"
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, content in artifacts.items():
        if isinstance(content, str):
            (out_dir / name).write_text(content, encoding="utf-8")
    return out_dir


class PreviewApp:
    """The edit-preview application under test.

    Owns a TemplateLookup with a precompiled module directory, a registry
    of warmed Template objects, a registered custom error page, and a
    local-only log that keeps the original exception chain.
    """

    def __init__(self, template_dir, module_dir, report):
        self.template_dir = Path(template_dir)
        self.module_dir = Path(module_dir)
        self.report = report
        self.local_chain_log = []
        self.last_error = None
        self.last_traceback = None
        self.last_rich = None
        self.lookup = TemplateLookup(
            directories=[str(self.template_dir)],
            module_directory=str(self.module_dir),
            filesystem_checks=True,
            error_handler=self.handle_render_error,
        )
        # The registered, normal custom error page is a Mako template.
        self.error_page = Template(filename=str(ERROR_PAGE_SRC))
        self.warmed = {}

    def warm(self):
        """Compile and warm every local template plus the error page."""

        for uri in ("shell.mako", "panel.mako", PREVIEW_URI):
            self.warmed[uri] = self.lookup.get_template(uri)
        safe_output = self.warmed[PREVIEW_URI].render_unicode(
            trigger_runtime=False
        )
        self.report.check(
            "预热渲染成功且嵌套 include 的 panel 输出存在",
            "preview.mako（v1 已预热编译）" in safe_output
            and "嵌套包含片段 panel.mako" in safe_output,
            safe_output[:120],
        )
        self.error_page.render_unicode()
        self.report.check("自定义错误页模板编译并预热成功", True)

    def build_rich(self, error, tb):
        rich = RichTraceback(error=error, traceback=tb)
        chain = []
        current = error
        while current is not None and len(chain) < 10:
            chain.append("%s: %s" % (type(current).__name__, current))
            current = current.__cause__ or current.__context__
        self.local_chain_log.append(
            {
                "chain": chain,
                "formatted": "".join(
                    traceback.format_exception(type(error), error, tb)
                ),
            }
        )
        return rich

    def render_error_page(self, error, tb):
        rich = self.build_rich(error, tb)
        self.last_rich = rich
        page = self.error_page.render_unicode(tback=rich, error=error)
        return page, rich

    def handle_render_error(self, context, error):
        """Registered error_handler: publish the custom page while keeping
        the original chain in the local log."""

        tb = sys.exc_info()[2]
        self.last_error = error
        self.last_traceback = tb
        page, _rich = self.render_error_page(error, tb)
        # The failed render may already hold partial output; replace the
        # buffer with the standalone custom error page, like the built-in
        # HTML error path does.
        context._buffer_stack[:] = [FastEncodingBuffer()]
        context.write(page)
        return True


def _bump_mtime(path, seconds_ahead=120):
    future = time.time() + seconds_ahead
    os.utime(path, (future, future))


def scenario_runtime_failure(workdir, report):
    report.log("\n=== 场景一：旧编译结果仍在渲染（运行失败） ===")
    template_dir = workdir / "templates"
    module_dir = workdir / "modules"
    shutil.copytree(TEMPLATES_SRC, template_dir)
    module_dir.mkdir(parents=True)

    app = PreviewApp(template_dir, module_dir, report)
    app.warm()

    v1_bytes = (TEMPLATES_SRC / "preview.mako").read_bytes()
    v1_text = v1_bytes.decode("utf-8")
    old_line = marker_line(v1_text, OLD_MARKER)
    report.log(
        "旧版本 preview.mako 中 %s 位于第 %d 行" % (OLD_MARKER, old_line)
    )

    # Replace the same-named main template: moved failure line, new marker,
    # and a forward timestamp so the mtime check observes the update.
    time.sleep(1.05)
    runtime_v2 = (REPLACED_SRC / "preview.runtime.mako").read_text(
        encoding="utf-8"
    )
    shutil.copyfile(
        REPLACED_SRC / "preview.runtime.mako",
        template_dir / PREVIEW_URI,
    )
    _bump_mtime(template_dir / PREVIEW_URI)
    new_line = marker_line(runtime_v2, NEW_MARKER)
    report.log(
        "替换后 preview.mako 中 %s 位于第 %d 行（旧行号 %d）"
        % (NEW_MARKER, new_line, old_line)
    )

    # A reload path recompiles the same URI into the same precompiled
    # cache, overwriting the deterministic module path and registry keys.
    reload_lookup = TemplateLookup(
        directories=[str(template_dir)],
        module_directory=str(module_dir),
    )
    v2_template = reload_lookup.get_template(PREVIEW_URI)
    v2_digest = sha256_bytes((template_dir / PREVIEW_URI).read_bytes())
    report.check(
        "同名文件更新后重新编译了 v2",
        v2_template._mmarker.source_digest == v2_digest
        and v2_template._mmarker.source_digest != sha256_bytes(v1_bytes),
    )

    # The long-lived preview app keeps rendering the warmed OLD Template.
    page_output = app.warmed[PREVIEW_URI].render_unicode(trigger_runtime=True)

    error = app.last_error
    tb = app.last_traceback
    rich = app.last_rich
    location = rich.primary_location
    old_info = app.warmed[PREVIEW_URI]._mmarker

    report.log("\n-- 核对 A：生成代码的错误位置 --")
    generated_line = location.module_lineno
    generated_source = old_info.module_source
    generated_lines = generated_source.splitlines()
    generated_hit = (
        1 <= generated_line <= len(generated_lines)
        and OLD_MARKER in generated_lines[generated_line - 1]
    )
    report.check(
        "生成代码第 %d 行正是旧抛出语句" % generated_line,
        generated_hit,
        (
            generated_lines[generated_line - 1].strip()
            if generated_hit
            else "line out of range"
        ),
    )
    metadata = ModuleInfo.get_module_source_metadata(
        generated_source, full_line_map=True
    )
    mapped_line = metadata["full_line_map"][generated_line - 1]
    report.check(
        "生成代码第 %d 行映射回旧模板第 %d 行" % (generated_line, old_line),
        mapped_line == old_line,
        "mapped=%s" % mapped_line,
    )

    report.log("\n-- 核对 B：真正触发的模板原文（旧版本快照） --")
    report.check(
        "公开主位置模板标识为 %s" % PREVIEW_URI,
        location.template_id == PREVIEW_URI,
        str(location.template_id),
    )
    report.check(
        "主位置行号是旧版第 %d 行而非替换文件第 %d 行" % (old_line, new_line),
        location.lineno == old_line != new_line,
        "reported=%s" % location.lineno,
    )
    report.check(
        "定位源码行含旧标记且不含新标记",
        bool(location.source_line)
        and OLD_MARKER in location.source_line
        and NEW_MARKER not in location.source_line,
        repr(location.source_line),
    )
    report.check(
        "位置指纹等于仓库 v1 模板原文 sha256",
        location.source_digest
        == old_info.source_digest
        == sha256_bytes(v1_bytes),
    )
    disk_now = (template_dir / PREVIEW_URI).read_text(encoding="utf-8")
    report.check(
        "磁盘同名文件已是 v2（含新标记、不含旧标记）",
        NEW_MARKER in disk_now and OLD_MARKER not in disk_now,
    )
    report.check(
        "旧行号 %d 在替换文件上不是旧错误行" % old_line,
        OLD_MARKER not in disk_now.splitlines()[old_line - 1],
        disk_now.splitlines()[old_line - 1],
    )
    report.check(
        "新标记位于替换文件的不同行 %d" % new_line,
        new_line != old_line
        and NEW_MARKER in disk_now.splitlines()[new_line - 1],
    )
    shell_location = next(
        (loc for loc in rich.locations if loc.template_id == "shell.mako"),
        None,
    )
    report.check(
        "继承骨架 shell.mako 栈帧同样带版本定位",
        shell_location is not None and shell_location.lineno > 0,
    )

    report.log("\n-- 核对 C：两路公开输出 --")
    text_output = text_error_template().render_unicode(
        error=error, traceback=tb
    )
    file_pattern = r'File ".*%s", line %d, in (\w+)' % (
        re.escape(PREVIEW_URI),
        old_line,
    )
    text_file_line = re.search(file_pattern, text_output)
    report.check(
        "路线1 文本诊断指出 %s 第 %d 行" % (PREVIEW_URI, old_line),
        text_file_line is not None,
        "未找到 File 行",
    )
    report.check(
        "路线1 文本诊断引用旧原文且不泄漏新标记",
        OLD_MARKER in text_output and NEW_MARKER not in text_output,
    )
    report.check(
        "路线2 自定义页声明 data-template-id/data-line",
        'data-template-id="%s"' % PREVIEW_URI in page_output
        and 'data-line="%d"' % old_line in page_output,
    )
    report.check(
        "路线2 自定义页展示旧标记且不含新标记",
        OLD_MARKER in page_output and NEW_MARKER not in page_output,
    )
    report.check(
        "路线2 自定义页逐帧列出多层模板位置",
        'data-template-id="shell.mako"' in page_output
        and 'data-template-id="%s"' % PREVIEW_URI in page_output,
    )

    report.log("\n-- 核对 D：本地异常链保留 --")
    report.check(
        "应用捕获的原始异常仍是旧版 RuntimeError",
        isinstance(error, RuntimeError) and OLD_MARKER in str(error),
    )
    chain_record = app.local_chain_log[-1]
    report.check(
        "本地日志保留完整 traceback 文本",
        "Traceback (most recent call last)" in chain_record["formatted"]
        and OLD_MARKER in chain_record["formatted"],
    )
    report.check(
        "RichTraceback.error 即原异常对象（未包装替换）",
        rich.error is error,
    )

    report.log("\n-- 帧映射表（生成位置 -> 当时渲染的模板版本） --")
    for frame in rich.locations:
        digest = (frame.source_digest or "")[:12]
        report.log(
            "  %-14s gen=%-3s -> %s:%d  digest=%s"
            % (
                frame.function or "?",
                frame.module_lineno,
                frame.template_id,
                frame.lineno,
                digest,
            )
        )

    location_json = json.dumps(
        [frame.as_dict() for frame in rich.locations],
        ensure_ascii=False,
        indent=2,
    )
    artifact_dir = dump_artifacts(
        workdir,
        {
            "runtime-text-diagnostic.txt": text_output,
            "runtime-custom-error-page.html": page_output,
            "runtime-locations.json": location_json,
            "runtime-local-chain.log": chain_record["formatted"],
            "runtime-old-preview-generated.py": old_info.module_source,
            "runtime-old-preview-source.mako": v1_text,
        },
    )
    report.log("两路输出与证据已写入：%s" % artifact_dir)
    return {
        "page_output": page_output,
        "text_output": text_output,
        "rich": rich,
        "old_line": old_line,
        "new_line": new_line,
        "artifact_dir": artifact_dir,
    }


def scenario_compile_failure(workdir, report):
    report.log("\n=== 场景二：更新后触发编译失败 ===")
    template_dir = workdir / "templates"
    module_dir = workdir / "modules"
    shutil.copytree(TEMPLATES_SRC, template_dir)
    module_dir.mkdir(parents=True)

    app = PreviewApp(template_dir, module_dir, report)
    app.warm()

    time.sleep(1.05)
    bad_text = (REPLACED_SRC / "preview.compile-bad.mako").read_text(
        encoding="utf-8"
    )
    bad_line = marker_line(bad_text, BAD_FRAGMENT)
    shutil.copyfile(
        REPLACED_SRC / "preview.compile-bad.mako",
        template_dir / PREVIEW_URI,
    )
    _bump_mtime(template_dir / PREVIEW_URI)
    report.log(
        "编译失败版非法控制片段位于第 %d 行：%s" % (bad_line, BAD_FRAGMENT)
    )

    caught = None
    caught_tb = None
    try:
        # Request entry resolves the template; compilation happens while
        # constructing the Template.
        app.lookup.get_template(PREVIEW_URI)
    except exceptions.MakoException as exc:
        caught = exc
        caught_tb = sys.exc_info()[2]

    report.check(
        "编译失败抛出 Mako Syntax/Compile 异常",
        isinstance(
            caught,
            (exceptions.SyntaxException, exceptions.CompileException),
        ),
        repr(caught),
    )
    report.check(
        "编译异常携带稳定模板标识 uri=%s" % PREVIEW_URI,
        getattr(caught, "uri", None) == PREVIEW_URI,
        "uri=%r" % getattr(caught, "uri", None),
    )
    report.check(
        "编译异常行号指向替换文件坏行第 %d 行" % bad_line,
        getattr(caught, "lineno", None) == bad_line,
        "lineno=%r" % getattr(caught, "lineno", None),
    )

    # The same registered custom error page handles compile-time failures
    # at the application request boundary.
    page_output, rich = app.render_error_page(caught, caught_tb)
    location = rich.primary_location
    report.check(
        "自定义页公开主位置为 %s 第 %d 行" % (PREVIEW_URI, bad_line),
        location is not None
        and location.template_id == PREVIEW_URI
        and location.lineno == bad_line,
        repr(location),
    )
    report.check(
        "自定义页展示真正编译失败的模板原文（非法片段）",
        location.source_line is not None
        and BAD_FRAGMENT in location.source_line,
        repr(location.source_line),
    )
    report.check(
        "自定义页输出含 data-line=%d 与非法片段" % bad_line,
        'data-line="%d"' % bad_line in page_output
        and BAD_FRAGMENT in page_output,
    )

    text_output = text_error_template().render_unicode(
        error=caught, traceback=caught_tb
    )
    report.check(
        "路线1 文本诊断指出文件与第 %d 行" % bad_line,
        ("preview.mako' at line: %d" % bad_line) in text_output
        or ('preview.mako", line %d' % bad_line) in text_output,
    )
    html_output = exceptions.html_error_template().render_unicode(
        error=caught, traceback=caught_tb
    )
    report.check(
        "框架 HTML 诊断摘录了编译失败行",
        BAD_FRAGMENT in html_output
        or BAD_FRAGMENT.replace(" ", "&nbsp;") in html_output,
    )
    report.check(
        "编译失败同样在本地保留原始异常与 traceback",
        app.local_chain_log[-1]["chain"]
        and "SyntaxException" in app.local_chain_log[-1]["formatted"],
    )
    artifact_dir = dump_artifacts(
        workdir,
        {
            "compile-text-diagnostic.txt": text_output,
            "compile-html-diagnostic.html": html_output,
            "compile-custom-error-page.html": page_output,
            "compile-replaced-preview.mako": bad_text,
            "compile-local-chain.log": app.local_chain_log[-1]["formatted"],
        },
    )
    report.log("编译失败两路输出与证据已写入：%s" % artifact_dir)
    return {
        "page_output": page_output,
        "text_output": text_output,
        "html_output": html_output,
        "bad_line": bad_line,
        "artifact_dir": artifact_dir,
    }


def main():
    report = CheckReport()
    run_root = Path(tempfile.mkdtemp(prefix="mako-source-location-drill-"))
    report.log("演练工作目录（含预编译缓存，可复核）：%s" % run_root)
    try:
        runtime_work = run_root / "runtime"
        compile_work = run_root / "compile"
        runtime_work.mkdir()
        compile_work.mkdir()
        runtime_evidence = scenario_runtime_failure(runtime_work, report)
        compile_evidence = scenario_compile_failure(compile_work, report)

        report.log("\n=== 证据产物 ===")
        report.log("运行失败两路输出：%s" % runtime_evidence["artifact_dir"])
        report.log("编译失败两路输出：%s" % compile_evidence["artifact_dir"])

        report.log("\n=== 自定义错误页关键片段样例 ===")
        page = runtime_evidence["page_output"]
        for line in page.splitlines():
            if (
                "source-location" in line
                or "template-id" in line
                or ("frame" in line and "data-template" in line)
            ):
                report.log("  | " + line.strip()[:160])

        passed = sum(1 for _name, ok in report.checks if ok)
        report.log(
            "\n核对结果：%d 项检查，%d 项通过" % (len(report.checks), passed)
        )
        if report.passed:
            report.log("DRILL RESULT: PASS")
            return 0
        report.log("DRILL RESULT: FAIL")
        return 1
    finally:
        # Keep the workspace on disk for manual review; the path is printed
        # above. Set MAKO_DRILL_CLEANUP=1 to remove it.
        if os.environ.get("MAKO_DRILL_CLEANUP") == "1":
            shutil.rmtree(run_root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
