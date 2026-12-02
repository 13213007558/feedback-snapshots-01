#!/usr/bin/env python3
"""End-to-end verification for the path type contract service.

Runs every scenario from the task brief against the fixtures in ``configs/``:

1. Explicit path convention and pattern matching.
2. Single-document entry on the anchor + plain-date + explicit-string config.
3. The two short shared-date-style configs (explicit string accepted,
   explicit timestamp conflict rejected).
4. Multi-document entry on the four-document stream: cross-path anchor with
   different contracts, all-string document, explicit-type conflict document,
   and anchor-name reuse isolation.
5. Actual Python types / object identity / error paths / marks.
6. Contract-free ``yaml.safe_load`` / ``yaml.safe_load_all`` afterwards.
7. Proof that global PyYAML resolver/constructor state is never mutated.
8. CLI gate behaviour (exit codes and JSON report).

Exit code 0 means every check passed; otherwise a summary of failures is
printed and the exit code is 1.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402
from yaml import SafeLoader  # noqa: E402
from yaml.composer import ComposerError  # noqa: E402

import config_contract as cc  # noqa: E402

CONFIGS = ROOT / "configs"
SINGLE = CONFIGS / "release_single.yaml"
CASE_STRING = CONFIGS / "case_string.yaml"
CASE_CONFLICT = CONFIGS / "case_conflict.yaml"
STREAM = CONFIGS / "release_stream.yaml"

failures: list[str] = []
checks_run = 0


def check(condition: bool, label: str, detail: str = "") -> None:
    global checks_run
    checks_run += 1
    if condition:
        print(f"  PASS  {label}")
    else:
        failures.append(f"{label} {detail}".strip())
        print(f"  FAIL  {label} {detail}")


def section(title: str) -> None:
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


def type_of(value: object) -> str:
    return cc.type_name(value)


def show_type_tree(data: object, prefix: str = "", max_depth: int = 4) -> None:
    if max_depth <= 0:
        return
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, (dict, list)):
                print(f"  {prefix}{key}: {type_of(value)}")
                show_type_tree(value, prefix + "  ", max_depth - 1)
            else:
                print(f"  {prefix}{key}: {type_of(value)} = {value!r}")
    elif isinstance(data, list):
        for index, value in enumerate(data):
            if isinstance(value, (dict, list)):
                print(f"  {prefix}[{index}]: {type_of(value)}")
                show_type_tree(value, prefix + "  ", max_depth - 1)
            else:
                print(f"  {prefix}[{index}]: {type_of(value)} = {value!r}")


def violation_paths(report: cc.ContractReport) -> list[tuple[int, str]]:
    return [(v.document, v.path) for v in report.violations()]


# ---------------------------------------------------------------------------
# Snapshot global PyYAML parsing state BEFORE exercising the contract layer.
# ---------------------------------------------------------------------------
resolvers_before = copy.deepcopy(SafeLoader.yaml_implicit_resolvers)
constructors_before = dict(SafeLoader.yaml_constructors)
resolver_dict_before = SafeLoader.yaml_implicit_resolvers
constructor_dict_before = SafeLoader.yaml_constructors

section("1. 显式路径类型约定")
for contract in cc.DEFAULT_CONTRACTS:
    print(f"  contract {contract.path:<26} expected={contract.expected_name:<6} "
          f"tokens={contract.tokens}")
check(
    tuple(c.path for c in cc.DEFAULT_CONTRACTS) == ("release.date_code", "deployments[].date_code"),
    "默认合同恰好覆盖 release.date_code 与 deployments[].date_code",
)
check(all(c.expected is str for c in cc.DEFAULT_CONTRACTS), "两条合同的期望类型均为 str")
dep_contract = cc.DEFAULT_CONTRACTS[1]
check(dep_contract.matches(("deployments", 0, "date_code")), "deployments[0].date_code 命中通配合同")
check(dep_contract.matches(("deployments", 12, "date_code")), "deployments[12].date_code 命中通配合同")
check(not dep_contract.matches(("deployments", "api", "date_code")), "字符串索引不匹配序列通配")
check(
    cc.parse_path_pattern("deployments[*].date_code") == dep_contract.tokens,
    "deployments[*].date_code 与 deployments[].date_code 等价",
)
check(cc.canonical_path(("deployments", 0, "date_code")) == "deployments[0].date_code",
      "规范错误路径渲染为 deployments[0].date_code")

# ---------------------------------------------------------------------------
# 2. Single-document entry on the anchor / date / explicit-string config.
# ---------------------------------------------------------------------------
section("2. 单份安全加载入口：configs/release_single.yaml")
single_text = SINGLE.read_text(encoding="utf-8")
single_report = cc.validate(single_text, source_name=SINGLE.name)
check(len(single_report.documents) == 1, "单份文件只产生 1 个文档报告")
single_doc = single_report.documents[0]
single_data = single_doc.data
print("  实际返回对象类型：")
show_type_tree(single_data)

release = single_data["release"]
deployments = single_data["deployments"]
check(isinstance(release["date"], dt.date) and not isinstance(release["date"], dt.datetime),
      "release.date 普通日期仍解析为 datetime.date", f"got {type_of(release['date'])}")
check(release["date"] == dt.date(2026, 12, 3), "release.date 值为 2026-12-03")
check(release["date_code"] is release["date"],
      "锚点别名在两个路径返回同一个构造对象（身份一致）",
      f"id(date)={id(release['date'])} id(date_code)={id(release['date_code'])}")
check(not isinstance(release["date_code"], str),
      "release.date_code 实际类型是 date 而非 str（合同违例事实）",
      f"got {type_of(release['date_code'])}")
check(isinstance(release["issued_at"], dt.datetime) and release["issued_at"].tzinfo is not None,
      "其他日期时间字段仍按现有规则解析为带时区 datetime", f"got {release['issued_at']!r}")
check(isinstance(release["version"], str) and release["version"] == "2026.12.03",
      "引号显式字符串 version 保留为 str")
check(isinstance(release["revision"], str) and release["revision"] == "20261203",
      "!!str 显式字符串 revision 保留为 str")
check(isinstance(deployments[0]["date_code"], str)
      and deployments[0]["date_code"] == "2026-12-03",
      "deployments[0].date_code 引号字符串合法")
check(isinstance(deployments[1]["date_code"], dt.date),
      "deployments[1].date_code 裸日期解析为 date（违例事实）")

single_paths = [v.path for v in single_doc.violations]
check(single_paths == ["release.date_code", "deployments[1].date_code"],
      "单份报告的错误路径顺序与内容精确", f"got {single_paths}")
v0, v1 = single_doc.violations
check(v0.document == 0 and v0.expected == "str" and v0.actual == "datetime.date",
      "违例 1 的 document/expected/actual 正确", f"{v0}")
check(v0.yaml_tag == "tag:yaml.org,2002:timestamp" and v0.line == 7 and v0.column == 9,
      "违例 1 携带解析标签与源码位置（锚点定义处 line 7 col 9）", f"tag={v0.yaml_tag} mark={v0.line}:{v0.column}")
check(v1.path == "deployments[1].date_code" and v1.line == 16 and v1.column == 16,
      "违例 2 定位到 deployments[1].date_code 裸标量 (line 16 col 16)", f"{v1}")

print("\n  严格入口 cc.load 应拒绝：")
try:
    cc.load(single_text, source_name=SINGLE.name)
    check(False, "cc.load 对含违例的单份配置抛出 ContractTypeError")
except cc.ContractTypeError as exc:
    check(True, "cc.load 抛出 ContractTypeError")
    check([v.path for v in exc.violations] == single_paths, "异常携带全部错误路径")
    print("  " + str(exc).replace("\n", "\n  "))

# ---------------------------------------------------------------------------
# 3. The two short configs sharing the date style.
# ---------------------------------------------------------------------------
section("3. 两个共用日期样式的短配置：显式字符串通过 / 显式类型冲突拒绝")
string_text = CASE_STRING.read_text(encoding="utf-8")
conflict_text = CASE_CONFLICT.read_text(encoding="utf-8")

ok_data = cc.load_file(CASE_STRING)
check(cc.validate(string_text, source_name=CASE_STRING.name).ok,
      "case_string.yaml 通过合同校验")
check(isinstance(ok_data["release"]["date"], dt.date), "case_string: 普通日期仍是 date")
check(isinstance(ok_data["release"]["date_code"], str)
      and ok_data["release"]["date_code"] == "2026-12-03",
      "case_string: 显式引号 date_code 是字符串且值不变")
check(isinstance(ok_data["deployments"][0]["date_code"], str),
      "case_string: 部署记录 date_code 是字符串")

conflict_report = cc.validate(conflict_text, source_name=CASE_CONFLICT.name)
check(not conflict_report.ok and len(conflict_report.violations()) == 1,
      "case_conflict.yaml 只有 1 条违例（仅显式类型冲突）")
cv = conflict_report.violations()[0]
check(cv.path == "release.date_code" and cv.expected == "str"
      and cv.actual == "datetime.date",
      "case_conflict: 错误路径 release.date_code，期望 str 实际 datetime.date", f"{cv}")
check(cv.yaml_tag == "tag:yaml.org,2002:timestamp" and cv.line == 7 and cv.column == 14,
      "case_conflict: !!timestamp 显式标签位置 line 7 col 14", f"{cv.line}:{cv.column} tag={cv.yaml_tag}")
check(conflict_report.documents[0].data["release"]["date_code"] == dt.date(2026, 12, 3),
      "case_conflict: 合同层保留 SafeLoader 构造结果（显式 timestamp -> date）")
try:
    cc.load_file(CASE_CONFLICT)
    check(False, "cc.load_file(case_conflict.yaml) 被拒绝")
except cc.ContractTypeError as exc:
    check(True, "cc.load_file(case_conflict.yaml) 抛出 ContractTypeError 拒绝该文档")
    print("  " + str(exc).replace("\n", "\n  "))

# ---------------------------------------------------------------------------
# 4. Multi-document entry on the stream.
# ---------------------------------------------------------------------------
section("4. 多文档入口：configs/release_stream.yaml（4 份独立文档）")
stream_text = STREAM.read_text(encoding="utf-8")
stream_report = cc.validate(stream_text, source_name=STREAM.name)
check(len(stream_report.documents) == 4, "多文档流解析出 4 份文档（独立性）")
ok_flags = [doc.ok for doc in stream_report.documents]
check(ok_flags == [False, True, False, False],
      "各文档合同结果 = [违例, 合规, 违例, 违例]", f"got {ok_flags}")
print("  各文档实际类型与违例：")
for doc in stream_report.documents:
    print(f"  --- document[{doc.index}] ok={doc.ok} ---")
    show_type_tree(doc.data, prefix="    ")
    for violation in doc.violations:
        print(f"    VIOLATION {violation.render(include_document=False)}")

d0, d1, d2, d3 = stream_report.documents[0].data, stream_report.documents[1].data, \
    stream_report.documents[2].data, stream_report.documents[3].data

check(violation_paths(stream_report) == [
    (0, "release.date_code"),
    (2, "release.date_code"),
    (3, "release.date_code"),
], "多文档错误路径带文档下标且顺序精确", f"got {violation_paths(stream_report)}")

check(d0["release"]["date"] is d0["release"]["date_code"],
      "文档0：同一锚点标量在 release.date 与 release.date_code 共享同一对象")
check(d0["release"]["date"] == dt.date(2026, 12, 3), "文档0：共享标量值为 2026-12-03")
check(d0["deployments"][0]["date_code"] == "2026-12-03"
      and isinstance(d0["deployments"][0]["date_code"], str),
      "文档0：部署记录的显式字符串不受锚点违例影响")
check(stream_report.documents[0].violations[0].line == 7,
      "文档0 违例定位到锚点标量定义行 line 7")

check(d1["release"]["date"] == dt.date(2026, 12, 3)
      and isinstance(d1["release"]["date"], dt.date),
      "文档1：普通日期字段仍为 date")
check(isinstance(d1["release"]["date_code"], str) and d1["release"]["date_code"] == "2026-12-03",
      "文档1：!!str 显式 date_code 为字符串")
check(isinstance(d1["deployments"][0]["date_code"], str)
      and isinstance(d1["deployments"][1]["date_code"], str)
      and d1["deployments"][1]["date_code"] == "20261203-rc1",
      "文档1：两条部署记录 date_code 均为合法字符串")

check(d2["release"]["date_code"] == dt.date(2026, 12, 3)
      and isinstance(d2["release"]["date_code"], dt.date),
      "文档2：显式 !!timestamp 被 SafeLoader 构造为 date")
check(stream_report.documents[2].violations[0].line == 30
      and stream_report.documents[2].violations[0].yaml_tag == "tag:yaml.org,2002:timestamp",
      "文档2：仅显式类型冲突，位置 line 30")
check(isinstance(d2["deployments"][0]["date_code"], str),
      "文档2：同文档内合规的部署字符串不被误伤")

check(d3["release"]["date"] == dt.date(2027, 6, 1)
      and d3["release"]["date_code"] is d3["release"]["date"],
      "文档3：同名锚点在本文档解析为 2027-06-01（无文档0 的 2026 值泄漏）")
check(stream_report.documents[3].violations[0].actual == "datetime.date",
      "文档3：跨路径合同检查同样生效（release.date_code 违例）")

try:
    cc.load_all(stream_text, source_name=STREAM.name)
    check(False, "cc.load_all 对含违例的流抛出 ContractTypeError")
except cc.ContractTypeError as exc:
    check(True, "cc.load_all 聚合拒绝多文档流")
    check({v.document for v in exc.violations} == {0, 2, 3},
      "聚合异常覆盖文档 0/2/3，文档 1 不产生违例")
    check(exc.report is stream_report or exc.report is not None, "异常携带完整逐文档报告")
    print("  " + str(exc).replace("\n", "\n  "))

try:
    cc.load(stream_text)
    check(False, "单份入口遇到多文档流应抛出 ComposerError")
except ComposerError:
    check(True, "cc.load 与 yaml.safe_load 一致：多文档流触发 ComposerError（单份/多文档入口分离）")

valid_stream = "---\nrelease:\n  date_code: \"2026-12-03\"\n---\nrelease:\n  date_code: !!str 2026-12-03\n"
check(cc.load_all(valid_stream) == [
    {"release": {"date_code": "2026-12-03"}},
    {"release": {"date_code": "2026-12-03"}},
], "全部合规的多文档流由 cc.load_all 返回独立文档对象")

# ---------------------------------------------------------------------------
# 5. Contract-free loading AFTER every contract call.
# ---------------------------------------------------------------------------
section("5. 随后不带合同的普通 SafeLoader 加载（行为回归核对）")
plain_single = yaml.safe_load(single_text)
check(plain_single["release"]["date"] is plain_single["release"]["date_code"],
      "yaml.safe_load 单份：锚点别名仍共享同一对象")
check(type(plain_single["release"]["date"]).__name__ == "date",
      "yaml.safe_load 单份：裸日期仍是 datetime.date")
check(plain_single["deployments"][0]["date_code"] == "2026-12-03"
      and isinstance(plain_single["deployments"][0]["date_code"], str),
      "yaml.safe_load 单份：显式字符串仍是 str")

plain_docs = list(yaml.safe_load_all(stream_text))
check(len(plain_docs) == 4, "yaml.safe_load_all 流：仍得到 4 份文档")
check(plain_docs[0]["release"]["date_code"] == dt.date(2026, 12, 3),
      "yaml.safe_load_all 文档0：别名日期值不变")
check(plain_docs[2]["release"]["date_code"] == dt.date(2026, 12, 3),
      "yaml.safe_load_all 文档2：显式 timestamp 仍构造为 date（合同层未改动解析）")
check(plain_docs[3]["release"]["date"] == dt.date(2027, 6, 1),
      "yaml.safe_load_all 文档3：锚点复用隔离保持")
plain_conflict = yaml.safe_load(conflict_text)
check(isinstance(plain_conflict["release"]["date_code"], dt.date),
      "case_conflict 不带合同加载成功且得到 date（拒绝只发生在合同层）")
probe = yaml.safe_load("plain_date: 2026-12-03\nquoted_date: \"2026-12-03\"\n")
check(isinstance(probe["plain_date"], dt.date) and isinstance(probe["quoted_date"], str),
      "任意新输入的全局默认解析仍是 裸日期->date / 引号->str")

# ---------------------------------------------------------------------------
# 6. Global parser state untouched.
# ---------------------------------------------------------------------------
section("6. 全局解析状态未被任何 loader 临时改动")
resolvers_after = copy.deepcopy(SafeLoader.yaml_implicit_resolvers)
constructors_after = dict(SafeLoader.yaml_constructors)
check(resolvers_after == resolvers_before, "SafeLoader.yaml_implicit_resolvers 调用前后深相等")
check(constructors_after == constructors_before, "SafeLoader.yaml_constructors 调用前后相等")
check(SafeLoader.yaml_implicit_resolvers is resolver_dict_before,
      "未替换/重建全局隐式解析表对象")
check(SafeLoader.yaml_constructors is constructor_dict_before,
      "未替换/重建全局构造器表对象")
module_source = (ROOT / "config_contract" / "contract.py").read_text(encoding="utf-8")
check("add_constructor(" not in module_source and "add_implicit_resolver(" not in module_source,
      "合同模块自身不调用任何全局注册 API（仅定义 per-stream 子类）")
check(issubclass(cc.ContractSafeLoader, yaml.SafeLoader), "ContractSafeLoader 是 SafeLoader 子类")

# ---------------------------------------------------------------------------
# 7. CLI gate behaviour in a fresh interpreter.
# ---------------------------------------------------------------------------
section("7. CLI 入口（全新子进程）")
env = os.environ.copy()
env["PYTHONPATH"] = str(ROOT) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
cli_ok = subprocess.run(
    [sys.executable, "-m", "config_contract", "check", str(CASE_STRING)],
    cwd=str(ROOT), env=env, capture_output=True, text=True,
)
check(cli_ok.returncode == 0, "CLI 对合规文件退出码 0", cli_ok.stderr.strip())
check("All 1 file(s) satisfy" in cli_ok.stdout, "CLI 打印通过汇总")

cli_bad = subprocess.run(
    [sys.executable, "-m", "config_contract", "check", str(CASE_CONFLICT), "--json"],
    cwd=str(ROOT), env=env, capture_output=True, text=True,
)
check(cli_bad.returncode == 1, "CLI 对冲突文件退出码 1")
try:
    json_payload = json.loads(cli_bad.stdout)
    jv = json_payload[0]["documents"][0]["violations"][0]
    check(jv["path"] == "release.date_code" and jv["actual"] == "datetime.date"
          and jv["line"] == 7,
          "CLI --json 输出包含结构化错误路径/类型/行号", json.dumps(jv, ensure_ascii=False))
except json.JSONDecodeError as exc:
    check(False, "CLI --json 输出可解析", f"{exc}; stdout={cli_bad.stdout[:200]}")

cli_set = subprocess.run(
    [sys.executable, "-m", "config_contract", "check",
     str(CASE_STRING), str(CASE_CONFLICT), str(STREAM)],
    cwd=str(ROOT), env=env, capture_output=True, text=True,
)
check(cli_set.returncode == 1, "CLI 对一组文件（含违例）退出码 1（部署门禁语义）")
check("release_stream.yaml#document[0]" in cli_set.stdout,
      "CLI 多文档报告带文档下标")

# ---------------------------------------------------------------------------
# Summary.
# ---------------------------------------------------------------------------
section(f"核对完成：{checks_run} 项检查，{len(failures)} 项失败")
if failures:
    print("失败项：")
    for item in failures:
        print(f"  - {item}")
    print("\nVERIFY FAILED")
    sys.exit(1)
print("全部检查通过：类型、错误路径、多文档独立性、锚点跨路径合同、")
print("合同后普通加载结果与全局解析状态均符合预期。")
print("VERIFY PASSED")
