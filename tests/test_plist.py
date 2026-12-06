from __future__ import annotations

import datetime
import sys
import uuid
from plistlib import UID
from unittest.mock import patch

import pytest

from dissect.util.plist import NSKeyedArchiver


@pytest.mark.skipif(sys.version_info < (3, 8), reason="requires python3.8 or higher")
def test_plist_nskeyedarchiver() -> None:
    data = {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {
            "root": UID(1),
        },
        "$objects": [
            # 0
            "$null",
            # 1
            {
                "$class": UID(2),
                "Null": UID(0),
                "Integer": 1337,
                "String": UID(3),
                "Bytes": b"bytes",
                "Data": UID(4),
                "UUID": UID(6),
                "Date": UID(8),
                "URL": UID(10),
                "URLBaseless": UID(13),
                "Array": UID(15),
                "Set": UID(17),
                "Dict": UID(19),
            },
            # 2
            {
                "$classname": "TestObject",
                "$classes": ["TestObject", "NSObject"],
            },
            # 3
            "TestString",
            # 4
            {
                "$class": UID(5),
                "NS.data": b"\x00" * 4,
            },
            # 5
            {
                "$classname": "NSMutableData",
                "$classes": ["NSMutableData", "NSData", "NSObject"],
            },
            # 6
            {
                "$class": UID(7),
                "NS.uuidbytes": b"\x00" * 16,
            },
            # 7
            {
                "$classname": "NSUUID",
                "$classes": ["NSUUID", "NSObject"],
            },
            # 8
            {
                "$class": UID(9),
                "NS.time": 660837352.084823,
            },
            # 9
            {
                "$classname": "NSDate",
                "$classes": ["NSDate", "NSObject"],
            },
            # 10
            {
                "$class": UID(14),
                "NS.base": UID(11),
                "NS.relative": UID(12),
            },
            # 11
            "http://base",
            # 12
            "relative",
            # 13
            {
                "$class": UID(14),
                "NS.base": UID(0),
                "NS.relative": UID(12),
            },
            # 14
            {
                "$classname": "NSURL",
                "$classes": ["NSURL", "NSObject"],
            },
            # 15
            {
                "$class": UID(16),
                "NS.objects": [1, UID(3)],
            },
            # 16
            {
                "$classname": "NSMutableArray",
                "$classes": ["NSMutableArray", "NSArray", "NSObject"],
            },
            # 17
            {
                "$class": UID(18),
                "NS.objects": [1, UID(3)],
            },
            # 18
            {
                "$classname": "NSMutableSet",
                "$classes": ["NSMutableSet", "NSSet", "NSObject"],
            },
            # 19
            {
                "$class": UID(21),
                "NS.keys": [UID(20)],
                "NS.objects": [UID(3)],
            },
            # 20
            "DictKey",
            # 21
            {
                "$classname": "NSMutableDictionary",
                "$classes": ["NSMutableDictionary", "NSDictionary", "NSObject"],
            },
        ],
    }
    with patch("plistlib.load", return_value=data):
        obj = NSKeyedArchiver(None)
        assert "root" in obj.top

        root = obj["root"]
        assert root._classname == "TestObject"
        assert root.Null is None
        assert root.Integer == 1337
        assert root.String == "TestString"
        assert root.Bytes == b"bytes"
        assert root.Data == b"\x00" * 4
        assert root.UUID == uuid.UUID("00000000-0000-0000-0000-000000000000")  # noqa: SIM300
        assert root.Date == datetime.datetime(2021, 12, 10, 13, 55, 52, 84823, tzinfo=datetime.timezone.utc)
        assert root.URL == "http://base/relative"
        assert root.URLBaseless == "relative"
        assert root.Array == root.Set == [1, "TestString"]
        assert list(root.Dict.items()) == [("DictKey", "TestString")]


def _evidence_archive() -> dict:
    from plistlib import UID

    return {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {
            "first": UID(3),
            "second": UID(4),
        },
        "$objects": [
            # 0
            "$null",
            # 1: shared object, intentionally reached from both roots
            {
                "$class": UID(2),
                "name": UID(7),
                "next": UID(8),
            },
            # 2: shared class
            {
                "$classname": "Shared",
                "$classes": ["Shared", "NSObject"],
            },
            # 3: first root -> shared
            {
                "$class": UID(2),
                "child": UID(1),
                "missing": UID(42),
            },
            # 4: second root -> shared
            {
                "$class": UID(2),
                "child": UID(1),
            },
            # 5: cycle A -> B -> A
            {
                "$class": UID(6),
                "other": UID(8),
            },
            # 6
            {
                "$classname": "Cycle",
                "$classes": ["Cycle", "NSObject"],
            },
            # 7
            "shared name",
            # 8: cycle B -> A
            {
                "$class": UID(6),
                "other": UID(5),
            },
        ],
    }


def _evidence_package(roots: list[str] | None = None, **kwargs) -> bytes:
    from dissect.util.nskeyed_evidence import EvidenceExporter

    return EvidenceExporter(_evidence_archive(), **kwargs).export(roots).to_bytes()


def test_plist_evidence_shared_identity_and_unresolved() -> None:
    import json

    from dissect.util.nskeyed_evidence import EdgeStatus, load, object_identity

    package = _evidence_package()
    reloaded = load(package)

    first = reloaded.roots["first"]
    second = reloaded.roots["second"]
    shared_first = next(edge.target for edge in reloaded.objects[first].edges if edge.path == "$top:first/child")
    shared_second = next(edge.target for edge in reloaded.objects[second].edges if edge.path == "$top:second/child")

    assert first != second
    assert shared_first == shared_second == "objects[1]"
    assert object_identity(shared_first) == "uid:1"

    missing = next(edge for edge in reloaded.objects[first].edges if edge.path == "$top:first/missing")
    assert missing.status is EdgeStatus.UNRESOLVED
    assert missing.target == "objects[42]"
    assert reloaded.objects[missing.target].expanded is False
    assert "not present" in reloaded.objects[missing.target].reason
    assert missing in reloaded.unresolved

    data = json.loads(package)
    root_record = next(obj for obj in data["objects"] if obj["address"] == first)
    assert root_record["object_id"] == "uid:3"
    assert any(edge["target"] == "objects[42]" for edge in root_record["edges"])


def test_plist_evidence_is_deterministic_across_root_order() -> None:
    from dissect.util.nskeyed_evidence import load

    forward = _evidence_package(["first", "second"])
    reverse = _evidence_package(["second", "first"])

    assert forward == reverse
    assert load(forward).as_dict() == load(reverse).as_dict()


def test_plist_evidence_cycle_is_retained_not_reentered() -> None:
    from dissect.util.nskeyed_evidence import EdgeStatus, load

    package = load(_evidence_package(["first"]))
    cycle_edge = next(
        edge for edge in package.objects["objects[1]"].edges if edge.path == "$top:first/child/next"
    )
    assert cycle_edge.status is EdgeStatus.EXPANDED
    back_edge = next(
        edge for edge in package.objects["objects[5]"].edges if edge.path == "$top:first/child/next/other/other"
    )
    assert back_edge.status is EdgeStatus.RETAINED
    assert back_edge.reason == "cycle"


def test_plist_evidence_denied_path_does_not_borrow_from_shared_target() -> None:
    from dissect.util.nskeyed_evidence import EdgeStatus, load

    package = load(
        _evidence_package(
            ["first", "second"],
            allowed_paths=["$top:first", "$top:first/child/**", "$top:first/child/$class"],
        )
    )

    first_child = next(
        edge for edge in package.objects[package.roots["first"]].edges if edge.path == "$top:first/child"
    )
    assert first_child.status is EdgeStatus.EXPANDED
    assert package.objects[package.roots["first"]].expanded is True
    assert package.objects[package.roots["second"]].expanded is False
    assert package.objects[package.roots["second"]].reason == "path is not permitted"


def test_plist_evidence_tamper_is_rejected() -> None:
    import json

    import pytest

    from dissect.util.nskeyed_evidence import InvalidEvidenceError, load

    data = json.loads(_evidence_package())
    data["objects"][0]["edges"][0]["status"] = "forbidden"

    with pytest.raises(InvalidEvidenceError, match="digest mismatch"):
        load(json.dumps(data).encode())

    data = json.loads(_evidence_package())
    data["objects"][0]["object_id"] = "uid:2"

    with pytest.raises(InvalidEvidenceError, match="identity does not match"):
        load(json.dumps(data).encode())


def _resign(data: dict) -> bytes:
    import hashlib
    import json

    body = dict(data)
    body.pop("digest", None)
    digest = "sha256:" + hashlib.sha256(
        (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
    ).hexdigest()
    data["digest"] = digest
    return (json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def test_plist_evidence_rejects_forged_path_status() -> None:
    import json

    import pytest

    from dissect.util.nskeyed_evidence import InvalidEvidenceError, load

    data = json.loads(_evidence_package(["first"], allowed_paths=["$top:first", "$top:first/child/**"]))
    shared = next(obj for obj in data["objects"] if obj["address"] == "objects[1]")
    shared_path = next(entry for entry in shared["paths"] if entry["path"] == "$top:first/child")
    assert shared_path["status"] == "expanded"
    shared_path["status"] = "forbidden"

    with pytest.raises(InvalidEvidenceError, match="conflicts with"):
        load(_resign(data))


def test_plist_evidence_rejects_expansion_outside_scope() -> None:
    import json

    import pytest

    from dissect.util.nskeyed_evidence import InvalidEvidenceError, load

    data = json.loads(
        _evidence_package(
            ["first", "second"],
            allowed_paths=["$top:first", "$top:first/child/**", "$top:first/child/$class"],
        )
    )
    second_root = next(obj for obj in data["objects"] if obj["address"] == "objects[4]")
    second_root["expanded"] = True
    second_root["reason"] = "forged"

    with pytest.raises(InvalidEvidenceError, match="not marked as access-denied"):
        load(_resign(data))


def test_plist_evidence_rejects_unresolved_object_with_value() -> None:
    import json

    import pytest

    from dissect.util.nskeyed_evidence import InvalidEvidenceError, load

    data = json.loads(_evidence_package(["first"]))
    missing = next(obj for obj in data["objects"] if obj["address"] == "objects[42]")
    missing["kind"] = "string"
    missing["value"] = "fabricated"

    with pytest.raises(InvalidEvidenceError, match="substantiated"):
        load(_resign(data))


def test_plist_evidence_mixed_access_is_order_independent() -> None:
    allowed = ["$top:first", "$top:first/child/**"]
    forward = _evidence_package(["first", "second"], allowed_paths=allowed)
    reverse = _evidence_package(["second", "first"], allowed_paths=allowed)
    assert forward == reverse

    from dissect.util.nskeyed_evidence import EdgeStatus, load

    package = load(forward)
    assert package.objects["objects[1]"].expanded is True
    assert package.objects["objects[1]"].paths == (
        ("$top:first/child", EdgeStatus.EXPANDED),
    )
    second_root = package.objects[package.roots["second"]]
    assert second_root.expanded is False
    assert second_root.reason == "path is not permitted"
    assert second_root.paths == (("$top:second", EdgeStatus.FORBIDDEN),)


def test_plist_evidence_unresolved_top_level_root() -> None:
    from plistlib import UID

    from dissect.util.nskeyed_evidence import EdgeStatus, EvidenceExporter, ObjectKind

    archive = {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"missing": UID(7)},
        "$objects": ["$null"],
    }

    package = EvidenceExporter(archive).export()
    record = package.objects["objects[7]"]
    assert package.roots == {"missing": "objects[7]"}
    assert record.kind is ObjectKind.UNRESOLVED
    assert record.expanded is False
    assert record.paths == (("$top:missing", EdgeStatus.UNRESOLVED),)
    assert record.reason == "target object is not present in $objects"
