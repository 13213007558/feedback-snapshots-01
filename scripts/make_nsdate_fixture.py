#!/usr/bin/env python3
"""根据 evidence/evidence.json 中 NS-D 的原值重新生成 NSKeyedArchiver 夹具。

NSKeyedArchiver 的 UID 对象引用只能写入二进制 plist（plistlib 的 XML
写入器不支持 plistlib.UID），因此产物为二进制 plist，与真实 macOS
NSKeyedArchiver 文件形态一致。重跑本脚本可保证 plist 与证据 JSON 同源。
"""

from __future__ import annotations

import json
import plistlib
import sys
from pathlib import Path
from plistlib import UID

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE_PATH = ROOT / "evidence" / "evidence.json"
OUTPUT_PATH = ROOT / "evidence" / "nsdate_reference.plist"


def build_plist(ns_time: float, record_id: str) -> dict:
    return {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {
            "root": UID(1),
        },
        "$objects": [
            # 0: 归档器约定的 $null 占位
            "$null",
            # 1: 顶层事件记录（自定义类，原型用 NSObject 基类解析）
            {
                "$class": UID(2),
                "recordId": record_id,
                "EventDate": UID(3),
            },
            # 2: TimelineEventRecord 类描述
            {
                "$classname": "TimelineEventRecord",
                "$classes": ["TimelineEventRecord", "NSObject"],
            },
            # 3: NSDate 对象，NS.time 即 Cocoa 秒原值
            {
                "$class": UID(4),
                "NS.time": ns_time,
            },
            # 4: NSDate 类描述
            {
                "$classname": "NSDate",
                "$classes": ["NSDate", "NSObject"],
            },
        ],
    }


def main() -> int:
    evidence = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
    record = next(item for item in evidence["records"] if item["id"] == "NS-D")
    reference = record["object_reference"]
    ns_time = float(record["raw"])
    plist = build_plist(ns_time, reference["expected_record_id"])

    with OUTPUT_PATH.open("wb") as handle:
        plistlib.dump(plist, handle, fmt=plistlib.FMT_BINARY)

    print(f"wrote {OUTPUT_PATH.relative_to(ROOT)}: NS.time={ns_time!r}, recordId={reference['expected_record_id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
