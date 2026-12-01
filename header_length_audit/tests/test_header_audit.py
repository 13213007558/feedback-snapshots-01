"""header_length_audit 的回归测试。

运行（仓库根目录）::

    .venv/bin/python -m unittest header_length_audit.tests.test_header_audit -v

测试在临时目录中重新生成全部夹具，不依赖已提交的 fixtures/ 产物；
另有一组用例会校验仓库内随交付的 fixtures/ 与 reports/ 保持一致。
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import dpkt

from header_length_audit import make_fixtures
from header_length_audit.explain import audit_file, build_connection_compare
from header_length_audit.verify import standalone_parse, verify_report

PACKAGE_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = PACKAGE_DIR.parent
FIXTURE_DIR = REPO_ROOT / "fixtures"
REPORT_DIR = REPO_ROOT / "reports"


class MatrixFixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.tmp = Path(cls._tmp.name)
        make_fixtures.build_all(cls.tmp)
        cls.eth_report = audit_file(cls.tmp / "ethernet_headlen.pcapng")
        cls.sll_report = audit_file(cls.tmp / "linux_sll_headlen.pcapng")
        cls.edge_report = audit_file(cls.tmp / "edge_truncations.pcapng")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_ethernet_three_case_matrix(self):
        recs = self.eth_report["records"]
        self.assertEqual([r["record_index"] for r in recs], [0, 1, 2])
        self.assertEqual(self.eth_report["summary"]["records_eligible_for_header_stats"], 2)
        self.assertEqual(self.eth_report["summary"]["records_excluded"], [1])

        full, trunc, decl = recs
        self.assertEqual(full["classification"], "complete")
        self.assertTrue(full["eligibility"]["include_in_header_expansion_stats"])
        self.assertEqual(full["final_readable_boundary"]["offset"], 74)
        self.assertEqual(full["header_lengths_proven"],
                         {"l2_header_bytes": 14, "ipv4_header_bytes": 28, "ipv4_ihl": 7,
                          "tcp_header_bytes": 32, "tcp_data_offset_words": 8})
        self.assertEqual(full["connection"]["tuple"],
                         "tcp:192.0.2.10:49152-198.51.100.20:80")
        self.assertEqual(full["timestamp"]["utc"], "2026-12-01T10:00:00.000000Z")
        self.assertEqual(full["interface"]["snaplen"], 65535)

        self.assertEqual(trunc["classification"], "truncated_header")
        self.assertFalse(trunc["eligibility"]["include_in_header_expansion_stats"])
        self.assertEqual(trunc["final_readable_boundary"]["offset"], 34)
        self.assertEqual(trunc["cut"]["cut_layer"], "ipv4_options")
        self.assertEqual(trunc["cut"]["cut_offset"], 40)
        self.assertEqual(trunc["cut"]["bytes_missing_to_complete_ip_header"], 2)
        self.assertEqual(trunc["lengths"]["captured_len"], 40)
        self.assertEqual(trunc["lengths"]["declared_wire_len"], 94)
        self.assertEqual(trunc["interface"]["snaplen"], 40)
        self.assertEqual(trunc["lengths"]["caplen_vs_interface_snaplen"],
                         "equals_interface_snaplen")
        self.assertIsNone(trunc["connection"])
        self.assertTrue(any("RecordRoute" in p for p in trunc["provable"]))
        self.assertTrue(any("TCP/UDP" in u for u in trunc["undeterminable"]))

        self.assertEqual(decl["classification"], "declared_wire_longer")
        self.assertTrue(decl["eligibility"]["include_in_header_expansion_stats"])
        self.assertEqual(decl["eligibility"]["tier"],
                         "headers_proven_declared_tail_unverified")
        self.assertEqual(decl["final_readable_boundary"]["offset"], 74)
        self.assertEqual(decl["header_lengths_proven"]["ipv4_header_bytes"], 28)
        self.assertEqual(decl["header_lengths_proven"]["tcp_header_bytes"], 32)
        self.assertEqual(decl["lengths"]["captured_len"], 94)
        self.assertEqual(decl["lengths"]["declared_wire_len"], 118)
        self.assertEqual(decl["lengths"]["declared_extra_octets_beyond_capture"], 24)
        self.assertTrue(any("24" in u for u in decl["undeterminable"]))

    def test_sll_link_control_matrix(self):
        recs = self.sll_report["records"]
        full, trunc, decl = recs
        self.assertEqual(full["interface"]["linktype"], 113)
        self.assertEqual(full["interface"]["linktype_name"],
                         "Linux cooked capture v1 (DLT_LINUX_SLL)")
        self.assertEqual(full["final_readable_boundary"]["offset"], 76)
        self.assertEqual(full["header_lengths_proven"]["l2_header_bytes"], 16)
        self.assertEqual(full["header_lengths_proven"]["ipv4_header_bytes"], 28)
        self.assertEqual(full["header_lengths_proven"]["tcp_header_bytes"], 32)
        self.assertEqual(full["connection"]["tuple"],
                         "tcp:192.0.2.10:49152-198.51.100.20:80")

        self.assertEqual(trunc["final_readable_boundary"]["offset"], 36)
        self.assertEqual(trunc["cut"]["cut_layer"], "ipv4_options")
        self.assertEqual(trunc["cut"]["cut_offset"], 42)
        self.assertFalse(trunc["eligibility"]["include_in_header_expansion_stats"])
        self.assertEqual(trunc["interface"]["snaplen"], 42)

        self.assertEqual(decl["classification"], "declared_wire_longer")
        self.assertTrue(decl["eligibility"]["include_in_header_expansion_stats"])
        self.assertEqual(decl["final_readable_boundary"]["offset"], 76)
        self.assertEqual(decl["lengths"]["declared_wire_len"], 120)

        # 两种链路的三条时间戳必须完全一致（同一报文的对照）
        eth_ts = [r["timestamp"]["ticks"] for r in self.eth_report["records"]]
        sll_ts = [r["timestamp"]["ticks"] for r in self.sll_report["records"]]
        self.assertEqual(eth_ts, sll_ts)

    def test_edge_truncation_records(self):
        recs = self.edge_report["records"]
        tcp_opt, tcp_fixed = recs
        self.assertEqual(tcp_opt["cut"]["cut_layer"], "tcp_options")
        self.assertEqual(tcp_opt["cut"]["cut_offset"], 68)
        self.assertEqual(tcp_opt["final_readable_boundary"]["offset"], 62)
        self.assertFalse(tcp_opt["eligibility"]["include_in_header_expansion_stats"])
        self.assertEqual(tcp_opt["boundaries"][2]["status"], "truncated_in_options")

        self.assertEqual(tcp_fixed["cut"]["cut_layer"], "tcp_fixed")
        self.assertEqual(tcp_fixed["cut"]["cut_offset"], 54)
        self.assertEqual(tcp_fixed["final_readable_boundary"]["offset"], 42)
        self.assertFalse(tcp_fixed["eligibility"]["include_in_header_expansion_stats"])
        # 朴素截断记录没有保留原始长度
        self.assertEqual(tcp_fixed["lengths"]["captured_len"],
                         tcp_fixed["lengths"]["declared_wire_len"])

    def test_independent_verifier_passes(self):
        for name, report in (
                ("ethernet_headlen.pcapng", self.eth_report),
                ("linux_sll_headlen.pcapng", self.sll_report),
                ("edge_truncations.pcapng", self.edge_report)):
            report_path = self.tmp / (name + ".json")
            report_path.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
            result = verify_report(self.tmp / name, report_path)
            self.assertTrue(result["ok"], msg=json.dumps(result["checks"], ensure_ascii=False))
            self.assertEqual(result["summary"]["records_failed"], 0)

    def test_verifier_catches_tampered_boundary(self):
        report = json.loads(json.dumps(self.eth_report))
        report["records"][1]["final_readable_boundary"]["offset"] = 999
        report_path = self.tmp / "tampered.json"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        result = verify_report(self.tmp / "ethernet_headlen.pcapng", report_path)
        self.assertFalse(result["ok"])
        failed = [r for r in result["record_results"] if not r["ok"]]
        self.assertEqual(len(failed), 1)
        self.assertIn("最终边界不一致", " ".join(failed[0]["mismatches"]))

    def test_dpkt_reader_and_standalone_parse_agree(self):
        raw = standalone_parse(self.tmp / "ethernet_headlen.pcapng")
        with open(self.tmp / "ethernet_headlen.pcapng", "rb") as fh:
            dpkt_records = list(dpkt.pcapng.Reader(fh))
        self.assertEqual(len(dpkt_records), len(raw["records"]))
        for (ts, pkt), rec in zip(dpkt_records, raw["records"]):
            self.assertEqual(pkt, rec["data"])
            self.assertAlmostEqual(ts, rec["ticks"] * rec["interface_info"]["resolution"],
                                   delta=1e-6)
        # dpkt 的 Reader 只暴露第一个 IDB；本工具索引保留全部三个接口
        self.assertEqual(len(raw["interfaces"]), 3)
        self.assertEqual([i["snaplen"] for i in raw["interfaces"]], [65535, 40, 65535])

    def test_dpkt_lenient_parse_hides_truncation(self):
        # 截在 IPv4 选项中的记录：dpkt 普通解码不抛错，但选项字节被静默切短
        raw = standalone_parse(self.tmp / "ethernet_headlen.pcapng")
        trunc_data = raw["records"][1]["data"]
        eth = dpkt.ethernet.Ethernet(trunc_data)
        ip = eth.data
        self.assertIsInstance(ip, dpkt.ip.IP)
        self.assertEqual((ip._v_hl & 0x0F) * 4, 28)  # 长度字段仍声称 28
        self.assertEqual(len(ip.opts), 6)           # 实际只有 6 个选项字节
        # 严格走查器则明确判定截断并给出 34 的最终边界
        self.assertEqual(self.eth_report["records"][1]["final_readable_boundary"]["offset"], 34)

    def test_connection_compare_cross_link(self):
        compare = build_connection_compare([self.eth_report, self.sll_report])
        self.assertEqual(len(compare["connections"]), 1)
        conn = compare["connections"][0]
        self.assertEqual(conn["tuple"], "tcp:192.0.2.10:49152-198.51.100.20:80")
        self.assertTrue(conn["cross_link_control"])
        self.assertEqual(conn["proven_header_lengths"]["l2"], [14, 16])
        self.assertEqual(conn["proven_header_lengths"]["ipv4"], [28])
        self.assertEqual(conn["proven_header_lengths"]["l4"], [32])
        self.assertTrue(conn["inner_header_length_consistent_across_links"])
        self.assertEqual(conn["eligible_observation_count"], 4)
        by_capture = conn["header_length_by_capture"]
        self.assertEqual(by_capture["ethernet_headlen.pcapng"]["l2_header_bytes"], 14)
        self.assertEqual(by_capture["ethernet_headlen.pcapng"]["ipv4_header_bytes"], 28)
        self.assertEqual(by_capture["ethernet_headlen.pcapng"]["l4_header_bytes"], 32)
        self.assertEqual(by_capture["linux_sll_headlen.pcapng"]["l2_header_bytes"], 16)
        self.assertTrue(
            by_capture["ethernet_headlen.pcapng"]["lengths_consistent_within_capture"])
        verdict = conn["cross_segment_header_comparison"]
        self.assertTrue(verdict["inner_ipv4_header_match_across_segments"])
        self.assertTrue(verdict["inner_l4_header_match_across_segments"])
        self.assertTrue(verdict["l2_header_differs_due_to_link_encapsulation"])
        self.assertTrue(verdict["usable_for_header_expansion_stats"])


class DeliveredArtifactsTest(unittest.TestCase):
    """随仓库交付的 fixtures/ 与 reports/ 必须当前可复核。"""

    def test_committed_fixtures_and_reports_verify(self):
        if not FIXTURE_DIR.exists():
            self.skipTest("交付夹具目录不存在（仅在完整交付环境运行）")
        for stem in ("ethernet_headlen", "linux_sll_headlen", "edge_truncations"):
            capture = FIXTURE_DIR / f"{stem}.pcapng"
            report_path = REPORT_DIR / f"{stem}.report.json"
            if not capture.exists() or not report_path.exists():
                self.skipTest(f"缺少 {stem} 交付产物")
            result = verify_report(capture, report_path)
            self.assertTrue(result["ok"],
                            msg=f"{stem}: {json.dumps(result['checks'], ensure_ascii=False)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
