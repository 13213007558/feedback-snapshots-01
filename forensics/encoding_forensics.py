# -*- coding: utf-8 -*-
"""html5lib 编码取证对照（可运行）。

把一次 HTML 处理拆成三个互相独立的观测阶段，并把每阶段的证据落盘：

  1. 输入探测 input probe : 字节进入 HTMLInputStream 后、任何树节点产生前，
                            BOM / override / transport / meta 嗅探得到的初始
                            编码及其置信度。
  2. 重新解析 reparse      : 解析中遇到 meta charset，changeEncoding() 把
                            暂定编码改成确定编码；同编码只升级置信度，
                            异编码 seek(0) 抛 _ReparseException 从头重读。
  3. 导出补声明 export     : 序列化时 inject_meta_charset 过滤器在 head 中
                            注入或改写 <meta charset>，这是写出阶段的动作，
                            与当初用什么编码解码没有因果关系。

另提供 verify 子命令：只凭工单里的最小线索 + 成品字节即可复核，
并明确“仅剩历史成品”时能证明什么、不能证明什么。

不修改 html5lib 库本身，只用子类化 / 包装的方式挂观测点。
"""
from __future__ import absolute_import, division, print_function, unicode_literals

import argparse
import hashlib
import io
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import html5lib  # noqa: E402
from html5lib import _inputstream
from html5lib.html5parser import HTMLParser
from html5lib.serializer import serialize

# ---------------------------------------------------------------------------
# 通用小工具：哈希、字节级 BOM / meta 检查（不依赖 html5lib，复核时可独立运行）
# ---------------------------------------------------------------------------

BOM_TABLE = (
    (b"\xef\xbb\xbf", "utf-8", 3),
    (b"\xff\xfe\x00\x00", "utf-32le", 4),
    (b"\x00\x00\xfe\xff", "utf-32be", 4),
    (b"\xff\xfe", "utf-16le", 2),
    (b"\xfe\xff", "utf-16be", 2),
)

# 同时覆盖 <meta charset="utf-8"> 与序列化器产出的无引号 <meta charset=utf-8>
META_RE = re.compile(
    br"""<meta[^>]*?charset\s*=\s*["']?\s*([a-zA-Z0-9_\-:.]+)""",
    re.IGNORECASE,
)


def sha256_hex(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def detect_bom(raw):
    """纯字节 BOM 检查，返回 (编码名, 跳过字节数) 或 (None, 0)。"""
    for signature, name, size in BOM_TABLE:
        if raw.startswith(signature):
            return name, size
    return None, 0


def extract_meta_charset(raw):
    """提取 head 区域内的 meta charset 字面值。

    取证提取器刻意放宽到前 2048 字节，目的是“如实读出成品里写了什么”，
    与 HTMLInputStream.detectEncodingMeta 固定 1024 字节的 prescan 是两回事：
    后者决定初始探测编码，前者只负责把文档中的声明字面值取出来对照。
    """
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    match = META_RE.search(raw[:2048])
    if match:
        return match.group(1).decode("ascii").lower()
    return None


def count_replacement_chars(text):
    return text.count("�")


def extract_visible_text(tree):
    """从 etree 文档抽取所有文本节点，用换行连接，便于逐字复核。"""
    parts = []

    def walk(elem):
        if elem.text:
            parts.append(elem.text)
        for child in list(elem):
            walk(child)
            if child.tail:
                parts.append(child.tail)

    walk(tree)
    return "\n".join(p.strip() for p in parts if p.strip())


# ---------------------------------------------------------------------------
# 观测点 1+2：包装 HTMLInputStream.changeEncoding，记录重读事件
# ---------------------------------------------------------------------------

class ReparseRecorder(object):
    """上下文管理器：临时替换 HTMLBinaryInputStream.changeEncoding。

    注意 HTMLInputStream() 只是工厂函数，字节输入真正实例化的是
    HTMLBinaryInputStream；meta 触发的编码切换就发生在这个类的方法上。
    每次变更都留一条记录；调用原方法后若抛出 _ReparseException，
    标记为真正的“从头重读”，再原样向上抛。
    """

    target = _inputstream.HTMLBinaryInputStream

    def __init__(self):
        self.events = []
        self._original = self.target.changeEncoding

    def __enter__(self):
        recorder = self
        original = self._original

        def wrapped(self, new_encoding):
            before_name = self.charEncoding[0].name
            before_conf = self.charEncoding[1]
            looked_up = _inputstream.lookupEncoding(new_encoding)
            after_name = looked_up.name if looked_up is not None else None
            event = {
                "requested": new_encoding,
                "resolved": after_name,
                "before": before_name,
                "before_confidence": before_conf,
                "reparse": False,
                "confidence_only_upgrade": False,
            }
            try:
                original(self, new_encoding)
            except _inputstream._ReparseException as exc:
                event["reparse"] = True
                event["exception"] = str(exc)
                recorder.events.append(event)
                raise
            else:
                if after_name == before_name:
                    event["confidence_only_upgrade"] = True
                event["after"] = self.charEncoding[0].name
                event["after_confidence"] = self.charEncoding[1]
                recorder.events.append(event)

        self.target.changeEncoding = wrapped
        return self

    def __exit__(self, exc_type, exc, tb):
        self.target.changeEncoding = self._original
        return False


# ---------------------------------------------------------------------------
# 一次完整解析：同时拿到“输入探测”“重读”“实际采用编码”三组证据
# ---------------------------------------------------------------------------

def observe_parse(raw_bytes, label="", **kwargs):
    """解析字节并同时定格输入探测、重读、最终采用编码三组证据。

    kwargs 原样透传给 HTMLInputStream（override_encoding /
    transport_encoding / useChardet / default_encoding 等都支持）。
    """
    with ReparseRecorder() as recorder:
        parser = HTMLParser()
        tree = parser.parse(io.BytesIO(raw_bytes), **kwargs)

    stream = parser.tokenizer.stream
    bom_name, bom_skip = detect_bom(raw_bytes)
    probe_meta = extract_meta_charset(raw_bytes)
    text = extract_visible_text(tree)

    evidence = {
        "label": label,
        "input": {
            "byte_length": len(raw_bytes),
            "sha256": sha256_hex(raw_bytes),
            "bom_detected": bom_name,
            "bom_skip_bytes": bom_skip,
            "meta_charset_in_source_bytes": probe_meta,
            "override_encoding_arg": kwargs.get("override_encoding"),
            "transport_encoding_arg": kwargs.get("transport_encoding"),
            "use_chardet": kwargs.get("useChardet", True),
            "default_encoding_arg": kwargs.get("default_encoding",
                                               "windows-1252"),
            # HTMLInputStream 初始化结束时的探测结果（树尚未开始构建），
            # 真正的初始值在解析完成后用独立探针定格，见函数末尾。
            "initial_encoding": None,
            "initial_confidence": None,
        },
        "reparse_events": recorder.events,
        "adopted": {
            # 解析结束后输入流的最终状态 = 实际用于解码的编码
            "final_encoding": stream.charEncoding[0].name,
            "final_confidence": stream.charEncoding[1],
            "reparse_actually_happened": any(e["reparse"] for e in recorder.events),
        },
        "decoded_text_sha256": sha256_hex(text),
        "replacement_char_count": count_replacement_chars(text),
    }

    # 再单独构造一次输入流，仅用于定格“探测阶段”的初始值，
    # 不参与上面的真实解析，避免对主流程产生任何影响。
    probe_stream = _inputstream.HTMLInputStream(io.BytesIO(raw_bytes), **kwargs)
    evidence["input"]["initial_encoding"] = probe_stream.charEncoding[0].name
    evidence["input"]["initial_confidence"] = probe_stream.charEncoding[1]

    return tree, text, evidence


# ---------------------------------------------------------------------------
# 观测点 3：导出。同一棵树分别在注入 / 不注入 meta 两种模式下序列化
# ---------------------------------------------------------------------------

def observe_export(tree, export_encoding):
    injected = serialize(
        tree, encoding=export_encoding, inject_meta_charset=True
    )
    plain = serialize(
        tree, encoding=export_encoding, inject_meta_charset=False
    )
    return {
        "encoding": export_encoding,
        "injected_bytes_sha256": sha256_hex(injected),
        "plain_bytes_sha256": sha256_hex(plain),
        "meta_charset_in_injected_output": extract_meta_charset(injected),
        "meta_charset_in_plain_output": extract_meta_charset(plain),
        "injected_minus_plain_bytes": len(injected) - len(plain),
        "_injected": injected,
        "_plain": plain,
    }


def demonstrate_meta_rewrite():
    """单独演示导出阶段的“改写”而非“注入”。

    源树自带 <meta charset=gbk>，但导出用 utf-8：inject_meta_charset
    过滤器会把已有的 charset 直接改写成 utf-8。证明成品里的标签记录的是
    导出编码，不保留当初解码用 gbk 的事实。
    """
    source = (
        "<html><head><meta charset=\"gbk\"></head>"
        "<body><p>改写演示：你好。</p></body></html>"
    )
    tree = html5lib.parse(io.StringIO(source))
    exported = serialize(tree, encoding="utf-8", inject_meta_charset=True)
    plain = serialize(tree, encoding="utf-8", inject_meta_charset=False)
    return {
        "source_meta_charset": extract_meta_charset(source.encode("utf-8")),
        "export_encoding": "utf-8",
        "exported_meta_charset": extract_meta_charset(exported),
        "plain_meta_charset": extract_meta_charset(plain),
        "rewritten": extract_meta_charset(source.encode("utf-8"))
        != extract_meta_charset(exported),
        "exported_head_snippet": exported[:80].decode("utf-8", "replace"),
    }


# ---------------------------------------------------------------------------
# 两份很小的正常多语言样例
# ---------------------------------------------------------------------------

def build_samples():
    """返回 [(case_id, 描述, 源 unicode 文本模板, 字节编码方式, 解析参数)]。

    case A 默认识别：无 BOM、无 override，源里带 meta charset，
                     初始按 windows-1252 暂定，遇 meta 后触发真正重读。
    case B 显式输入：override_encoding 直接锁定 gbk（certain），
                     源里不放 meta，因此不发生重读。
    """
    # meta 之前放一段超过 prescan 窗口（1024 字节）的注释，使初始探测
    # 看不到声明、落到默认 windows-1252；解析器真正走到 head 内的 meta
    # 时才 changeEncoding -> seek(0) 触发完整重读。
    padding = "<!--" + ("x" * 1040) + "-->"
    case_a_source = (
        "<!DOCTYPE html>\n"
        "<html><head>" + padding +
        "<meta charset=\"utf-8\">"
        "<title>多语言样例 A</title></head>\n"
        "<body><h1>取证对照 A</h1>\n"
        "<p>中文：春眠不觉晓。</p>\n"
        "<p>日本語：桜が咲く。</p>\n"
        "<p>Русский: Привет мир.</p>\n"
        "</body></html>\n"
    )
    case_b_source = (
        "<!DOCTYPE html>\n"
        "<html><head><title>多语言样例 B</title></head>\n"
        "<body><h1>取证对照 B</h1>\n"
        "<p>中文：床前明月光。</p>\n"
        "<p>Русский: Привет мир.</p>\n"
        "<p>日本語：ありがとうございます。</p>\n"
        "</body></html>\n"
    )
    return [
        {
            "case_id": "A_default_detect",
            "description": "默认识别：无 BOM / 无 override，关闭 chardet，靠源内 meta 触发重读",
            "source_text": case_a_source,
            "raw_bytes": case_a_source.encode("utf-8"),
            # 关闭 chardet 并固定默认编码，保证“prescan 漏看 meta ->
            # windows-1252 暂定 -> 解析期 meta 触发重读”在任何机器上可复现，
            # 不依赖宿主环境是否安装 chardet。
            "parse_kwargs": {"useChardet": False,
                             "default_encoding": "windows-1252"},
            "export_encoding": "utf-8",
        },
        {
            "case_id": "B_explicit_input",
            "description": "显式输入：override_encoding=gbk 锁定解码，源内无 meta",
            "source_text": case_b_source,
            "raw_bytes": case_b_source.encode("gbk"),
            "parse_kwargs": {"override_encoding": "gbk"},
            "export_encoding": "utf-8",
        },
    ]


# ---------------------------------------------------------------------------
# 工单：只保存必要线索（哈希、编码名、事件标志），不存正文全文
# ---------------------------------------------------------------------------

TICKET_FIELDS = (
    "case_id", "description", "input_byte_sha256", "bom",
    "source_meta_charset", "initial_encoding", "initial_confidence",
    "probe_use_chardet", "probe_default_encoding",
    "reparse_events", "reparse_happened", "adopted_encoding",
    "decoded_text_sha256", "replacement_char_count",
    "export_encoding", "product_meta_charset", "product_byte_sha256",
    "reread_adopted_encoding", "reread_text_sha256",
    "reread_matches_original_text",
    "counterfactual_applicable", "counterfactual_default_encoding",
    "counterfactual_text_sha256", "counterfactual_matches_correct_text",
)


def build_ticket(case, parse_ev, export_ev, reread_ev, counter_ev):
    ticket = {
        "case_id": case["case_id"],
        "description": case["description"],
        "input_byte_sha256": parse_ev["input"]["sha256"],
        "bom": parse_ev["input"]["bom_detected"],
        "source_meta_charset": parse_ev["input"]["meta_charset_in_source_bytes"],
        "initial_encoding": parse_ev["input"]["initial_encoding"],
        "initial_confidence": parse_ev["input"]["initial_confidence"],
        # 记录探测参数，复核时原样回填，保证结论不依赖宿主是否装了 chardet
        "probe_use_chardet": parse_ev["input"]["use_chardet"],
        "probe_default_encoding": parse_ev["input"]["default_encoding_arg"],
        "reparse_events": [
            {k: v for k, v in event.items() if k != "exception"}
            for event in parse_ev["reparse_events"]
        ],
        "reparse_happened": parse_ev["adopted"]["reparse_actually_happened"],
        "adopted_encoding": parse_ev["adopted"]["final_encoding"],
        "decoded_text_sha256": parse_ev["decoded_text_sha256"],
        "replacement_char_count": parse_ev["replacement_char_count"],
        "export_encoding": export_ev["encoding"],
        "product_meta_charset": export_ev["meta_charset_in_injected_output"],
        "product_byte_sha256": export_ev["injected_bytes_sha256"],
        "reread_adopted_encoding": reread_ev["adopted"]["final_encoding"],
        "reread_text_sha256": reread_ev["decoded_text_sha256"],
        "reread_matches_original_text":
            reread_ev["decoded_text_sha256"] == parse_ev["decoded_text_sha256"],
        # 反面对照仅对“显式输入”样例有意义；默认探测样例留 None
        "counterfactual_applicable": counter_ev is not None,
        "counterfactual_default_encoding":
            counter_ev["adopted"]["final_encoding"] if counter_ev else None,
        "counterfactual_text_sha256":
            counter_ev["decoded_text_sha256"] if counter_ev else None,
        "counterfactual_matches_correct_text":
            (counter_ev["decoded_text_sha256"]
             == parse_ev["decoded_text_sha256"])
            if counter_ev else None,
    }
    assert set(ticket) == set(TICKET_FIELDS)
    return ticket


# ---------------------------------------------------------------------------
# run：完整取证流程并落盘
# ---------------------------------------------------------------------------

def run(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    tickets = []

    for case in build_samples():
        case_dir = os.path.join(out_dir, case["case_id"])
        os.makedirs(case_dir, exist_ok=True)

        # 原始字节与原始 unicode 文本（完整证据，供逐字复核；不进工单）
        with open(os.path.join(case_dir, "source_raw.bin"), "wb") as fh:
            fh.write(case["raw_bytes"])
        with io.open(os.path.join(case_dir, "source_text.txt"), "w",
                     encoding="utf-8") as fh:
            fh.write(case["source_text"])

        # 阶段 1+2：输入探测与重读
        tree, decoded_text, parse_ev = observe_parse(
            case["raw_bytes"], label=case["case_id"], **case["parse_kwargs"]
        )
        with io.open(os.path.join(case_dir, "decoded_text.txt"), "w",
                     encoding="utf-8") as fh:
            fh.write(decoded_text)

        # 反面对照：同样的字节改走默认识别。仅对“显式输入”样例 B 有意义，
        # 用来展示缺少显式编码时会被误解码；样例 A 本来就是默认路径，
        # 再做一次没有新信息，记为 None。windows-1252 等单字节编码不会产生
        # U+FFFD，而是产出 mojibake，所以用“文本哈希是否仍等于正确文本”
        # 来判定，而不是数替换字符。
        if "override_encoding" in case["parse_kwargs"]:
            counter_kwargs = {k: v for k, v in case["parse_kwargs"].items()
                              if k != "override_encoding"}
            # 同样关闭 chardet，保证落到默认编码而不是被嗅探“救回”
            counter_kwargs.setdefault("useChardet", False)
            counter_kwargs.setdefault("default_encoding", "windows-1252")
            _, counter_text, counter_ev = observe_parse(
                case["raw_bytes"],
                label=case["case_id"] + "::counterfactual",
                **counter_kwargs
            )
            with io.open(os.path.join(case_dir,
                                      "counterfactual_text.txt"), "w",
                         encoding="utf-8") as fh:
                fh.write(counter_text)
        else:
            counter_ev = None

        # 阶段 3：导出（注入 / 不注入各一份）
        export_ev = observe_export(tree, case["export_encoding"])
        with open(os.path.join(case_dir, "product_injected.html"), "wb") as fh:
            fh.write(export_ev["_injected"])
        with open(os.path.join(case_dir, "product_plain.html"), "wb") as fh:
            fh.write(export_ev["_plain"])
        public_export = {k: v for k, v in export_ev.items()
                         if not k.startswith("_")}

        # 把最终成品重新读入（成品统一是 utf-8，且自带 meta）
        reread_tree, reread_text, reread_ev = observe_parse(
            export_ev["_injected"],
            label=case["case_id"] + "::reread-product",
        )
        with io.open(os.path.join(case_dir, "reread_text.txt"), "w",
                     encoding="utf-8") as fh:
            fh.write(reread_text)

        ticket = build_ticket(case, parse_ev, export_ev, reread_ev, counter_ev)
        tickets.append(ticket)

        full_report = {
            "stage_1_input_probe": parse_ev["input"],
            "stage_2_reparse_events": parse_ev["reparse_events"],
            "stage_2_adopted": parse_ev["adopted"],
            "stage_3_export": public_export,
            "product_reread": {
                "input": reread_ev["input"],
                "adopted": reread_ev["adopted"],
                "reparse_events": reread_ev["reparse_events"],
                "text_matches_first_parse":
                    reread_ev["decoded_text_sha256"]
                    == parse_ev["decoded_text_sha256"],
            },
            "counterfactual_default_scan": None if counter_ev is None else {
                "adopted": counter_ev["adopted"],
                "reparse_events": counter_ev["reparse_events"],
                "text_sha256": counter_ev["decoded_text_sha256"],
                "matches_correct_text":
                    counter_ev["decoded_text_sha256"]
                    == parse_ev["decoded_text_sha256"],
                "note": "单字节误解码产出 mojibake 而非 U+FFFD，故用哈希判定",
            },
            "ticket_minimal": ticket,
        }
        with io.open(os.path.join(case_dir, "report.json"), "w",
                     encoding="utf-8") as fh:
            json.dump(full_report, fh, ensure_ascii=False, indent=2,
                      sort_keys=True)

    with io.open(os.path.join(out_dir, "tickets.json"), "w",
                 encoding="utf-8") as fh:
        json.dump(tickets, fh, ensure_ascii=False, indent=2, sort_keys=True)

    # 附：导出阶段 meta 改写演示（独立于两份样例，专门区分注入与改写）
    rewrite = demonstrate_meta_rewrite()
    with io.open(os.path.join(out_dir, "meta_rewrite_demo.json"), "w",
                 encoding="utf-8") as fh:
        json.dump(rewrite, fh, ensure_ascii=False, indent=2, sort_keys=True)

    print("证据目录: %s" % out_dir)
    for ticket in tickets:
        print("  - %s: 初始 %s -> 采用 %s | 重读=%s | 成品 meta=%s"
              % (ticket["case_id"], ticket["initial_encoding"],
                 ticket["adopted_encoding"], ticket["reparse_happened"],
                 ticket["product_meta_charset"]))
    print("工单（仅必要线索）: %s" % os.path.join(out_dir, "tickets.json"))


# ---------------------------------------------------------------------------
# verify：仅凭 工单 + 成品字节 独立复核
# ---------------------------------------------------------------------------

def verify(out_dir):
    ticket_path = os.path.join(out_dir, "tickets.json")
    with io.open(ticket_path, "r", encoding="utf-8") as fh:
        tickets = json.load(fh)

    all_ok = True
    for ticket in tickets:
        case_dir = os.path.join(out_dir, ticket["case_id"])
        product_path = os.path.join(case_dir, "product_injected.html")
        with open(product_path, "rb") as fh:
            product_bytes = fh.read()

        checks = []

        actual_hash = sha256_hex(product_bytes)
        checks.append(("成品字节哈希 == 工单 product_byte_sha256",
                       actual_hash == ticket["product_byte_sha256"]))

        actual_bom, _ = detect_bom(product_bytes)
        checks.append(("成品 BOM 与工单记录一致",
                       actual_bom == ticket["bom"] or actual_bom is None))

        actual_meta = extract_meta_charset(product_bytes)
        checks.append(("成品 meta charset == 工单 product_meta_charset",
                       actual_meta == ticket["product_meta_charset"]))

        # 用成品自身声明的编码解码，验证字节确实自洽
        try:
            product_bytes.decode(actual_meta or "utf-8")
            decode_ok = True
        except (UnicodeDecodeError, LookupError):
            decode_ok = False
        checks.append(("成品可被其声明编码无错解码", decode_ok))

        # 重新解析成品，核对采用编码与文本哈希
        _, _, reread = observe_parse(
            product_bytes, label=ticket["case_id"] + "::verify"
        )
        checks.append(("重读采用编码 == 工单 reread_adopted_encoding",
                       reread["adopted"]["final_encoding"]
                       == ticket["reread_adopted_encoding"]))
        checks.append(("重读文本哈希 == 工单 reread_text_sha256",
                       reread["decoded_text_sha256"]
                       == ticket["reread_text_sha256"]))

        # 若完整证据还在，再对原始字节 / 原始文本做端到端核对。
        # 显式输入样例按工单采用编码回填 override；默认探测样例不传。
        source_path = os.path.join(case_dir, "source_raw.bin")
        if os.path.exists(source_path):
            with open(source_path, "rb") as fh:
                source_bytes = fh.read()
            checks.append(("原始字节哈希 == 工单 input_byte_sha256",
                           sha256_hex(source_bytes)
                           == ticket["input_byte_sha256"]))
            source_kwargs = {
                "useChardet": ticket["probe_use_chardet"],
                "default_encoding": ticket["probe_default_encoding"],
            }
            if ticket["initial_confidence"] == "certain" and \
                    ticket["source_meta_charset"] is None:
                source_kwargs["override_encoding"] = \
                    ticket["adopted_encoding"]
            _, _, first = observe_parse(
                source_bytes,
                label=ticket["case_id"] + "::verify-source",
                **source_kwargs
            )
            checks.append(("原始解析文本哈希 == 工单 decoded_text_sha256",
                           first["decoded_text_sha256"]
                           == ticket["decoded_text_sha256"]))
            checks.append(("初始探测编码 == 工单 initial_encoding",
                           first["input"]["initial_encoding"]
                           == ticket["initial_encoding"]))
            checks.append(("重读标志 == 工单 reparse_happened",
                           first["adopted"]["reparse_actually_happened"]
                           == ticket["reparse_happened"]))
        else:
            print("    （未保留 source_raw.bin，跳过原始侧核对）")

        print("[%s] %s" % (ticket["case_id"], ticket["description"]))
        for name, ok in checks:
            all_ok = all_ok and ok
            print("    %s %s" % ("PASS" if ok else "FAIL", name))

    print("\n证据边界（仅剩历史成品、无工单时）:")
    print("  可证明: 成品当前字节的真实编码（试解码 + BOM）、")
    print("          成品 head 里 meta charset 的字面值、文本是否自洽。")
    print("  不可证明: 当初输入用什么编码解码、是否发生过重读、")
    print("          meta 是源文件自带还是导出时注入/改写、原始文本是什么。")
    print("  工单价值: 用哈希把成品锚定到当时的输入字节与解码文本，")
    print("          但工单本身不提供来源真实性，需配合保管链使用。")
    return 0 if all_ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="html5lib 编码三阶段取证对照"
    )
    sub = parser.add_subparsers(dest="command")

    run_p = sub.add_parser("run", help="生成样例并落盘全部证据与工单")
    run_p.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "evidence"))

    verify_p = sub.add_parser(
        "verify", help="仅凭工单与成品独立复核并说明证据边界")
    verify_p.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "evidence"))

    args = parser.parse_args(argv)
    if args.command == "run":
        run(args.out)
        return 0
    if args.command == "verify":
        return verify(args.out)
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
