# -*- coding: utf-8 -*-
"""forensics/encoding_forensics.py 的行为锁定测试。

只断言可独立复核的事实：探测编码、重读是否发生、采用编码、
导出 meta 的注入/改写、以及工单与成品字节的锚定关系。
"""
from __future__ import absolute_import, division, print_function, unicode_literals

import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import encoding_forensics as ef  # noqa: E402


def _case(case_id):
    for case in ef.build_samples():
        if case["case_id"] == case_id:
            return case
    raise KeyError(case_id)


def test_detect_bom_and_meta_extractors():
    assert ef.detect_bom(b"\xef\xbb\xbf<html>") == ("utf-8", 3)
    assert ef.detect_bom(b"<html>") == (None, 0)
    assert ef.extract_meta_charset(b'<meta charset=utf-8>') == "utf-8"
    assert ef.extract_meta_charset(b'<meta charset="gbk">') == "gbk"
    assert ef.extract_meta_charset(b"<html>") is None


def test_case_a_probe_then_real_reparse():
    case = _case("A_default_detect")
    _, text, evidence = ef.observe_parse(case["raw_bytes"], **case["parse_kwargs"])

    # 阶段 1：meta 在 1024 字节 prescan 之外，初始落到默认 windows-1252
    assert evidence["input"]["initial_encoding"] == "windows-1252"
    assert evidence["input"]["initial_confidence"] == "tentative"
    assert evidence["input"]["bom_detected"] is None

    # 阶段 2：解析走到 meta，异编码 -> seek(0) 真正重读
    assert evidence["adopted"]["reparse_actually_happened"] is True
    assert evidence["adopted"]["final_encoding"] == "utf-8"
    assert evidence["adopted"]["final_confidence"] == "certain"
    assert len(evidence["reparse_events"]) == 1
    event = evidence["reparse_events"][0]
    assert event["reparse"] is True
    assert event["before"] == "windows-1252"
    assert event["resolved"] == "utf-8"

    # 正确重读后多语言文本无损、无替换字符
    assert evidence["replacement_char_count"] == 0
    assert "春眠不觉晓" in text
    assert "Привет" in text


def test_case_b_explicit_input_no_reparse():
    case = _case("B_explicit_input")
    _, text, evidence = ef.observe_parse(case["raw_bytes"], **case["parse_kwargs"])

    # 阶段 1：override 直接锁定 gbk，置信度 certain
    assert evidence["input"]["initial_encoding"] == "gbk"
    assert evidence["input"]["initial_confidence"] == "certain"
    assert evidence["input"]["override_encoding_arg"] == "gbk"

    # 阶段 2：certain 编码不允许再切换，因此没有任何重读事件
    assert evidence["reparse_events"] == []
    assert evidence["adopted"]["reparse_actually_happened"] is False
    assert evidence["adopted"]["final_encoding"] == "gbk"
    assert "床前明月光" in text


def test_case_b_counterfactual_is_mojibake():
    case = _case("B_explicit_input")
    _, correct, correct_ev = ef.observe_parse(
        case["raw_bytes"], **case["parse_kwargs"])
    # 关闭 chardet 后走默认编码，结论不依赖宿主环境
    _, wrong, wrong_ev = ef.observe_parse(
        case["raw_bytes"], useChardet=False, default_encoding="windows-1252")

    # 默认识别落到 windows-1252，文本与正确解码不同（mojibake，而非 U+FFFD）
    assert wrong_ev["adopted"]["final_encoding"] == "windows-1252"
    assert wrong_ev["decoded_text_sha256"] != correct_ev["decoded_text_sha256"]
    assert wrong != correct
    assert "床前明月光" not in wrong


def test_export_injects_meta_for_b_and_preserves_for_a():
    case_b = _case("B_explicit_input")
    tree_b, _, _ = ef.observe_parse(case_b["raw_bytes"], **case_b["parse_kwargs"])
    export_b = ef.observe_export(tree_b, "utf-8")

    # B 源内无 meta：注入模式新增声明，plain 模式没有，且注入增加了字节
    assert export_b["meta_charset_in_injected_output"] == "utf-8"
    assert export_b["meta_charset_in_plain_output"] is None
    assert export_b["injected_minus_plain_bytes"] > 0

    case_a = _case("A_default_detect")
    tree_a, _, _ = ef.observe_parse(case_a["raw_bytes"], **case_a["parse_kwargs"])
    export_a = ef.observe_export(tree_a, "utf-8")

    # A 源内已有 meta：两种模式都带 charset，字节数相同，属于保留而非新增
    assert export_a["meta_charset_in_injected_output"] == "utf-8"
    assert export_a["meta_charset_in_plain_output"] == "utf-8"
    assert export_a["injected_minus_plain_bytes"] == 0


def test_meta_rewrite_demo():
    demo = ef.demonstrate_meta_rewrite()
    assert demo["source_meta_charset"] == "gbk"
    assert demo["export_encoding"] == "utf-8"
    assert demo["exported_meta_charset"] == "utf-8"
    assert demo["rewritten"] is True


def test_reread_product_roundtrip():
    case = _case("B_explicit_input")
    tree, _, first = ef.observe_parse(case["raw_bytes"], **case["parse_kwargs"])
    product = ef.observe_export(tree, "utf-8")["_injected"]
    _, _, reread = ef.observe_parse(product)

    # 成品自带 utf-8 meta，重读采用 utf-8，文本与首次解析逐字一致
    assert reread["adopted"]["final_encoding"] == "utf-8"
    assert reread["decoded_text_sha256"] == first["decoded_text_sha256"]


def test_run_and_verify_end_to_end(tmp_path):
    out = str(tmp_path / "evidence")
    ef.run(out)

    ticket_path = os.path.join(out, "tickets.json")
    with io.open(ticket_path, "r", encoding="utf-8") as fh:
        tickets = json.load(fh)
    by_id = {t["case_id"]: t for t in tickets}

    ticket_a = by_id["A_default_detect"]
    assert ticket_a["reparse_happened"] is True
    assert ticket_a["initial_encoding"] == "windows-1252"
    assert ticket_a["adopted_encoding"] == "utf-8"

    ticket_b = by_id["B_explicit_input"]
    assert ticket_b["reparse_happened"] is False
    assert ticket_b["adopted_encoding"] == "gbk"
    assert ticket_b["counterfactual_matches_correct_text"] is False
    # 工单只存哈希，不存任何正文片段
    raw_ticket = io.open(ticket_path, "r", encoding="utf-8").read()
    assert "床前明月光" not in raw_ticket

    # verify 全部检查通过（退出码 0）
    assert ef.verify(out) == 0
