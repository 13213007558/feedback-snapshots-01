# Copyright (C) 2026 Mandiant, Inc. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at: [package root]/LICENSE.txt
# Unless required by applicable law or agreed to in writing, software distributed under the License
# is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.
"""
Tests for optional namespace-aware XML path projection of EVTX event exports.

These tests exercise the acceptance scenario:
  * two records that share one BinXML template but carry different
    substitutions are projected independently;
  * sibling nodes with the same local name in different namespaces are
    distinguished by expanded name while bare local paths keep all of them
    in original order;
  * projected XML stays re-parseable and repeated matching children keep
    their original order;
  * exporting a projection before the full event never influences the full
    export (no template/tree reuse contamination).
"""

import os
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

import Evtx.Evtx as evtx
import Evtx.Views as e_views
from Evtx.Projection import (
    PathRule,
    ProjectionError,
    compile_paths,
    extract_event_identity,
    parse_path,
    project_element,
    project_xml,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(ROOT, "tests", "data")
SYSTEM_EVTX = os.path.join(DATA_DIR, "system.evtx")
ISSUE_38_EVTX = os.path.join(DATA_DIR, "issue_38.evtx")
EVTX_DUMP = os.path.join(ROOT, "evtx_scripts", "evtx_dump.py")

EVENT_NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def event_tag(local):
    return "{%s}%s" % (EVENT_NS, local)


def parse(xml_text):
    return ET.fromstring(xml_text.encode("utf-8") if isinstance(xml_text, str) else xml_text)


# Records 12050 and 12051 in system.evtx are EventID 7036 records that use
# the same chunk template (guid c5de9753-4214-9495-221e-f35b08a588e5 at chunk
# offset 0xaa6) with different param1/param2 substitutions.
SHARED_TEMPLATE_RECORD_A = 12050
SHARED_TEMPLATE_RECORD_B = 12051

SHARED_PATHS = [
    "Event/System/EventRecordID",
    "Event/System/Provider/@Name",
    "Event/EventData/Data",
]

EXPECTED_A_DATA = [
    ("param1", "Windows Modules Installer"),
    ("param2", "stopped"),
]
EXPECTED_B_DATA = [
    ("param1", "WinHTTP Web Proxy Auto-Discovery Service"),
    ("param2", "stopped"),
]

NAMESPACE_SIBLING_XML = """\
<Archive xmlns="urn:archive:core" xmlns:a="urn:vendor:a" xmlns:b="urn:vendor:b">
  <a:Item id="1">Alpha &amp; Co</a:Item>
  <b:Item id="2">Beta</b:Item>
  <a:Item id="3">Gamma</a:Item>
  <Other>keep-me-not-selected</Other>
</Archive>
"""


def test_default_export_still_returns_complete_event():
    with evtx.Evtx(SYSTEM_EVTX) as log:
        record = log.get_record(SHARED_TEMPLATE_RECORD_A)

        full = record.xml()

        # The default entry points are unchanged and equivalent.
        assert record.xml(paths=None) == full
        assert e_views.evtx_record_xml_view(record) == full
        assert e_views.evtx_record_xml_view(record, paths=None) == full

        # The complete event still carries the internal fields the projection
        # would drop.
        for marker in (
            "<Event ",
            "<System>",
            '<Provider Name="Service Control Manager"',
            "<EventRecordID>12050</EventRecordID>",
            "<Computer>WKS-WIN764BITB.shieldbase.local</Computer>",
            "<Binary>",
            "Windows Modules Installer",
        ):
            assert marker in full

        identity = extract_event_identity(full)
        assert identity == {
            "event_record_id": "12050",
            "record_number": 12050,
            "provider_name": "Service Control Manager",
        }


def test_two_records_share_binxml_template_but_project_values_independently():
    with evtx.Evtx(SYSTEM_EVTX) as log:
        record_a = log.get_record(SHARED_TEMPLATE_RECORD_A)
        record_b = log.get_record(SHARED_TEMPLATE_RECORD_B)

        template_a = record_a.root().template()
        template_b = record_b.root().template()
        # Same BinXML template definition reused by both records.
        assert template_a.guid() == template_b.guid()
        assert template_a._offset == template_b._offset

        # The substituted values really differ.
        assert "Windows Modules Installer" in record_a.xml()
        assert "WinHTTP Web Proxy Auto-Discovery Service" in record_b.xml()
        assert record_a.xml() != record_b.xml()

        projected_a = record_a.xml(paths=SHARED_PATHS)
        projected_b = record_b.xml(paths=SHARED_PATHS)

        root_a = parse(projected_a)
        root_b = parse(projected_b)

        # Projected documents are standalone re-parseable XML with the event
        # namespace preserved on the root.
        assert root_a.tag == event_tag("Event")
        assert root_b.tag == event_tag("Event")

        assert root_a.find(".//" + event_tag("EventRecordID")).text == str(SHARED_TEMPLATE_RECORD_A)
        assert root_b.find(".//" + event_tag("EventRecordID")).text == str(SHARED_TEMPLATE_RECORD_B)

        provider_a = root_a.find(".//" + event_tag("Provider"))
        provider_b = root_b.find(".//" + event_tag("Provider"))
        assert provider_a.get("Name") == "Service Control Manager"
        assert provider_b.get("Name") == "Service Control Manager"
        # Unselected Provider attributes are not carried into the projection.
        assert "Guid" not in provider_a.attrib

        data_a = [(node.get("Name"), node.text) for node in root_a.findall(".//" + event_tag("Data"))]
        data_b = [(node.get("Name"), node.text) for node in root_b.findall(".//" + event_tag("Data"))]
        # Duplicate matching <Data> children survive in original order.
        assert data_a == EXPECTED_A_DATA
        assert data_b == EXPECTED_B_DATA

        # No cross-record template/substitution leakage.
        assert "Windows Modules Installer" in projected_a
        assert "WinHTTP Web Proxy Auto-Discovery Service" not in projected_a
        assert "WinHTTP Web Proxy Auto-Discovery Service" in projected_b
        assert "Windows Modules Installer" not in projected_b

        # The Views-level and module-level entry points agree with Record.xml.
        assert e_views.evtx_record_xml_view(record_a, paths=SHARED_PATHS) == projected_a
        assert project_xml(record_a.xml(), SHARED_PATHS) == projected_a

        # The file/chunk streaming views expose the same projection contract.
        seen = {}
        for xml_text, source_record in e_views.evtx_file_xml_view(log.get_file_header(), paths=SHARED_PATHS):
            if source_record.record_num() in (SHARED_TEMPLATE_RECORD_A, SHARED_TEMPLATE_RECORD_B):
                seen[source_record.record_num()] = xml_text
        assert seen[SHARED_TEMPLATE_RECORD_A] == projected_a
        assert seen[SHARED_TEMPLATE_RECORD_B] == projected_b


def test_project_first_then_full_export_does_not_mutate_or_interfere():
    with evtx.Evtx(SYSTEM_EVTX) as log:
        record = log.get_record(SHARED_TEMPLATE_RECORD_A)

        # Follow the required ordering: projected export first.
        projected_first = record.xml(paths=SHARED_PATHS)
        assert "Windows Modules Installer" in projected_first
        assert "<Binary>" not in projected_first
        assert "WKS-WIN764BITB" not in projected_first

        # Then the complete export from the same record instance.
        full_after_projection = record.xml()

        # And a pristine full export from a freshly fetched record.
        fresh_record = log.get_record(SHARED_TEMPLATE_RECORD_A)
        full_pristine = fresh_record.xml()

        assert full_after_projection == full_pristine
        assert "Windows Modules Installer" in full_after_projection
        assert "<Binary>" in full_after_projection
        assert "<Computer>WKS-WIN764BITB.shieldbase.local</Computer>" in full_after_projection

        # Projection is deterministic and independent of previously used rules.
        assert record.xml(paths=SHARED_PATHS) == projected_first
        record.xml(paths=["Event/System/EventRecordID"])
        assert record.xml(paths=SHARED_PATHS) == projected_first

        # Re-projecting the projected XML through the same selector is stable
        # and the shared (projected) XML remains re-parseable.
        reprojected = project_xml(projected_first, SHARED_PATHS)
        assert parse(reprojected) is not None
        assert (
            project_xml(projected_first, ["Event/System/EventRecordID"]).count("<EventRecordID>12050</EventRecordID>")
            == 1
        )


def test_same_local_name_different_namespace_siblings_are_expanded_aware():
    # Selecting by expanded name {urn:vendor:a}Item keeps only the two
    # namespace-a siblings, including the duplicate in document order.
    only_a = project_xml(NAMESPACE_SIBLING_XML, ["{urn:vendor:a}Item"])
    root_a = parse(only_a)
    items_a = [node for node in root_a.iter() if node.tag.endswith("}Item")]
    assert [node.tag for node in items_a] == [
        "{urn:vendor:a}Item",
        "{urn:vendor:a}Item",
    ]
    assert [node.get("id") for node in items_a] == ["1", "3"]
    assert [node.text for node in items_a] == ["Alpha & Co", "Gamma"]
    # The namespace declaration required by the retained nodes is preserved.
    assert 'xmlns:a="urn:vendor:a"' in only_a
    assert "urn:vendor:b" not in only_a

    # Selecting the bare local name matches both namespaces and preserves the
    # original interleaved order of the repeated matching children.
    all_items_xml = project_xml(NAMESPACE_SIBLING_XML, ["Item"])
    root_all = parse(all_items_xml)
    items_all = [node for node in root_all.iter() if node.tag.endswith("}Item")]
    assert [(node.tag, node.get("id")) for node in items_all] == [
        ("{urn:vendor:a}Item", "1"),
        ("{urn:vendor:b}Item", "2"),
        ("{urn:vendor:a}Item", "3"),
    ]

    # The other expanded namespace is selectable on its own.
    only_b = project_xml(NAMESPACE_SIBLING_XML, ["{urn:vendor:b}Item"])
    root_b = parse(only_b)
    items_b = [node for node in root_b.iter() if node.tag.endswith("}Item")]
    assert [node.tag for node in items_b] == ["{urn:vendor:b}Item"]
    assert items_b[0].get("id") == "2"

    # Prefixed paths resolve against the namespaces declared by the document.
    prefixed = project_xml(NAMESPACE_SIBLING_XML, ["a:Item"])
    assert parse(prefixed) is not None
    assert [node.get("id") for node in parse(prefixed).iter() if node.tag.endswith("}Item")] == ["1", "3"]

    # Attribute selection is also judged by expanded names; unprefixed
    # attributes live in no namespace even when their owner is namespaced.
    attr_projection = project_xml(NAMESPACE_SIBLING_XML, ["{urn:vendor:a}Item/@id"])
    attr_root = parse(attr_projection)
    attr_items = [node for node in attr_root.iter() if node.tag.endswith("}Item")]
    assert [node.get("id") for node in attr_items] == ["1", "3"]
    assert all(set(node.attrib) == {"id"} for node in attr_items)

    # Predicates distinguish siblings by attribute value without reordering.
    predicated = project_xml(NAMESPACE_SIBLING_XML, ["Item[@id='2']"])
    predicated_root = parse(predicated)
    predicated_items = [node for node in predicated_root.iter() if node.tag.endswith("}Item")]
    assert len(predicated_items) == 1
    assert predicated_items[0].tag == "{urn:vendor:b}Item"

    # The projected shared XML can be parsed again by a standard XML reader and
    # fed back through the projection.
    round_trip = project_xml(only_a, ["{urn:vendor:a}Item"])
    assert [node.get("id") for node in parse(round_trip).iter() if node.tag.endswith("}Item")] == ["1", "3"]


def test_repeated_data_children_order_matches_full_record_source():
    with evtx.Evtx(ISSUE_38_EVTX) as log:
        record = log.get_record(1)
        full_root = parse(record.xml())
        expected_data = [(node.get("Name"), node.text) for node in full_root.findall(".//" + event_tag("Data"))]
        assert len(expected_data) == 5  # five Data nodes; PrivilegeList holds many lines
        assert expected_data[-1][0] == "PrivilegeList"
        assert "SeImpersonatePrivilege" in expected_data[-1][1]
        assert "\n" in expected_data[-1][1] and "\t" in expected_data[-1][1]

        projected = record.xml(paths=["Event/EventData/Data"])
        projected_root = parse(projected)
        actual_data = [(node.get("Name"), node.text) for node in projected_root.findall(".//" + event_tag("Data"))]
        # Every repeated matching child is retained, in source order, with the
        # exact (including whitespace/newline) substituted text.
        assert actual_data == expected_data

        names_projection = record.xml(paths=["Event/EventData/Data/@Name"])
        names_root = parse(names_projection)
        assert [node.get("Name") for node in names_root.findall(".//" + event_tag("Data"))] == [
            name for name, _text in expected_data
        ]


def test_projection_over_all_system_records_reconciles_identity():
    count = 0
    with evtx.Evtx(SYSTEM_EVTX) as log:
        for record in log.records():
            projected = record.xml(paths=["Event/System/EventRecordID", "Event/System/Provider/@Name"])
            root = parse(projected)
            record_id = root.find(".//" + event_tag("EventRecordID")).text.strip()
            assert record_id == str(record.record_num())
            assert root.find(".//" + event_tag("Provider")).get("Name")
            count += 1
    assert count > 1000


def test_real_event_crosses_multiple_namespaces_in_projection():
    # Record 12155 declares the standard event namespace on <Event> and a
    # different default manifest namespace on its <INFO_PNP_STATE> UserData node.
    manifest_ns = "http://manifests.microsoft.com/win/2004/08/windows/userpnp"
    with evtx.Evtx(SYSTEM_EVTX) as log:
        record = log.get_record(12155)
        projected = record.xml(
            paths=[
                "Event/System/EventRecordID",
                "Event/UserData/INFO_PNP_STATE/InstallSubsystemState",
            ]
        )
        root = parse(projected)

        assert root.tag == event_tag("Event")
        record_id = root.find(".//" + event_tag("EventRecordID"))
        assert record_id is not None and record_id.text == "12155"

        install_state = root.find(".//{%s}InstallSubsystemState" % manifest_ns)
        assert install_state is not None
        assert install_state.text == "False"
        # The sibling in the same manifest namespace that was not selected is
        # pruned together with the rest of the unselected subtree.
        assert root.find(".//{%s}CachingSubsystemState" % manifest_ns) is None
        # The projected document is a single well-formed, re-parseable document.
        ET.fromstring(projected.encode("utf-8"))


def test_path_rule_compilation_accepts_multiple_forms_and_rejects_bad_rules():
    rule = parse_path("Event/System/EventRecordID")
    assert isinstance(rule, PathRule)
    assert [step.local for step in rule.elements] == ["Event", "System", "EventRecordID"]
    assert rule.attributes == ()

    attr_rule = parse_path("Event/System/Provider/@Name")
    assert [step.local for step in attr_rule.elements] == ["Event", "System", "Provider"]
    assert [step.local for step in attr_rule.attributes] == ["Name"]

    assert len(compile_paths("Event")) == 1
    assert len(compile_paths(["Event/System", "Event/System/EventID"])) == 2
    tuple_rule = compile_paths(("Event", "System", "EventRecordID"))
    assert len(tuple_rule) == 1
    assert [step.local for step in tuple_rule[0].elements] == ["Event", "System", "EventRecordID"]
    assert compile_paths(None) == []
    assert compile_paths([PathRule.parse("Event")])[0] is not None

    with pytest.raises(ProjectionError):
        parse_path("")
    with pytest.raises(ProjectionError):
        parse_path("a:Item")  # prefix without a document/namespace binding
    with pytest.raises(ProjectionError):
        compile_paths([12345])


def test_project_element_copies_input_tree_and_preserves_order():
    source = parse(NAMESPACE_SIBLING_XML)
    projected = project_element(source, ["Item"])
    assert [node.tag for node in projected.iter() if node.tag.endswith("}Item")] == [
        "{urn:vendor:a}Item",
        "{urn:vendor:b}Item",
        "{urn:vendor:a}Item",
    ]
    # The caller's tree is untouched by the projection.
    assert len([child for child in source if child.tag.endswith("}Item")]) == 3
    assert source.find(".//{urn:archive:core}Other") is not None


def test_evtx_dump_cli_supports_repeatable_path_projection():
    env = dict(os.environ)
    env["PYTHONPATH"] = ROOT + os.pathsep + env.get("PYTHONPATH", "")

    run = subprocess.run(
        [sys.executable, EVTX_DUMP, ISSUE_38_EVTX, "--path", "Event/System/EventRecordID"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=ROOT,
        timeout=120,
    )
    assert run.returncode == 0, run.stderr.decode("utf-8", "replace")
    output = run.stdout.decode("utf-8")
    cli_root = parse(output)
    assert cli_root.find(".//" + event_tag("EventRecordID")).text.strip() == "17845"
    # Only the identity path was selected: EventData content is absent.
    assert "SubjectUserName" not in output
    assert "foobar" not in output

    run_multi = subprocess.run(
        [
            sys.executable,
            EVTX_DUMP,
            ISSUE_38_EVTX,
            "--xml-path",
            "Event/System/EventRecordID",
            "--project-path",
            "Event/EventData/Data",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=ROOT,
        timeout=120,
    )
    assert run_multi.returncode == 0, run_multi.stderr.decode("utf-8", "replace")
    multi_root = parse(run_multi.stdout.decode("utf-8"))
    data_nodes = multi_root.findall(".//" + event_tag("Data"))
    assert len(data_nodes) == 5
    assert [node.get("Name") for node in data_nodes][:2] == ["SubjectUserSid", "SubjectUserName"]
    assert "foobar" in run_multi.stdout.decode("utf-8")
