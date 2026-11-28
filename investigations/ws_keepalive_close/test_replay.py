import json
import unittest

from investigations.ws_keepalive_close import replay


class ReplayTimelineTests(unittest.TestCase):
    def load(self, scenario_id):
        path = replay.TIMELINES / f"{scenario_id}.json"
        return json.loads(path.read_text())

    def run_scenario(self, scenario_id):
        return replay.asyncio.run(replay.run(self.load(scenario_id)))

    def test_alert_survives_a_discarded_remote_close(self):
        summary = self.run_scenario("conn-a")

        self.assertEqual(summary["last_confirmed_heartbeat"]["id"], "hb-01")
        self.assertEqual(summary["last_ping_sent"]["id"], "hb-02")
        self.assertFalse(summary["close_direction"]["remote_close_seen_by_protocol"])
        self.assertIsNone(summary["close_direction"]["order"])
        self.assertEqual(summary["remote_close"], "undetermined")
        self.assertFalse(summary["remote_close_proven_absent"])
        self.assertEqual(summary["close_code_reported"], 1006)
        self.assertTrue(summary["tcp"]["remote_eof_observed"])
        self.assertIn("no close frame received", summary["close_exception"])
        self.assertTrue(
            any(
                entry["event"] == "inbound_close_ignored_after_fail"
                for entry in summary["ledger"]
            )
        )

    def test_alert_follows_a_confirmed_close_without_remote_fin(self):
        summary = self.run_scenario("conn-b")

        self.assertEqual(summary["last_confirmed_heartbeat"]["id"], "hb-01")
        self.assertEqual(summary["last_ping_sent"]["id"], "hb-02")
        self.assertEqual(
            summary["close_direction"]["remote_close"],
            {"code": 1000, "reason": "bye"},
        )
        self.assertEqual(summary["close_direction"]["order"], "remote_then_local")
        self.assertEqual(
            summary["close_direction"]["local_close_sent"]["triggered_by"], "echo"
        )
        self.assertEqual(summary["remote_close"], "observed")
        self.assertFalse(summary["tcp"]["remote_eof_observed"])
        self.assertTrue(summary["tcp"]["local_abort"])
        self.assertEqual(summary["close_code_reported"], 1000)

    def test_alert_follows_tcp_eof_without_any_close_frame(self):
        summary = self.run_scenario("conn-c")

        self.assertEqual(summary["last_confirmed_heartbeat"]["id"], "hb-01")
        self.assertEqual(summary["last_ping_sent"]["id"], "hb-02")
        self.assertFalse(summary["close_direction"]["remote_close_seen_by_protocol"])
        self.assertEqual(summary["remote_close"], "not_observed")
        self.assertFalse(summary["remote_close_proven_absent"])
        self.assertEqual(summary["close_code_reported"], 1006)
        self.assertTrue(summary["tcp"]["remote_eof_observed"])
        self.assertEqual(summary["close_exception"], "no close frame received or sent")

    def test_reports_are_reproducible(self):
        for scenario_id in ("conn-a", "conn-b", "conn-c"):
            with self.subTest(scenario_id=scenario_id):
                first = self.run_scenario(scenario_id)
                second = self.run_scenario(scenario_id)

                def sequence(summary):
                    return [
                        {key: value for key, value in entry.items() if key != "t"}
                        for entry in summary["ledger"]
                    ]

                self.assertEqual(sequence(first), sequence(second))
                self.assertEqual(first["close_exception"], second["close_exception"])

    def test_evidence_matches_golden_fixture(self):
        for scenario_id in ("conn-a", "conn-b", "conn-c"):
            with self.subTest(scenario_id=scenario_id):
                summary = self.run_scenario(scenario_id)
                fixture = json.loads(
                    (
                        replay.HERE / "fixtures" / f"{scenario_id}.expected.json"
                    ).read_text()
                )
                self.assertEqual(
                    [
                        {k: v for k, v in entry.items() if k != "t"}
                        for entry in summary["ledger"]
                    ],
                    fixture["event_sequence"],
                )
                for key in (
                    "remote_close",
                    "remote_close_reason",
                    "remote_close_proven_absent",
                    "close_exception",
                ):
                    self.assertEqual(summary[key], fixture[key])
                self.assertEqual(summary["close_direction"], fixture["close_direction"])
                self.assertEqual(
                    summary["last_confirmed_heartbeat"]["id"],
                    fixture["last_confirmed_heartbeat_id"],
                )
                self.assertEqual(
                    summary["last_ping_sent"]["id"], fixture["last_ping_sent_id"]
                )

    def test_no_application_payload_is_recorded(self):
        scenario = json.loads((replay.TIMELINES / "conn-a.json").read_text())
        scenario["events"] = [
            event for event in scenario["events"] if event["t"] < 60.0
        ] + [
            {"t": 30.0, "event": "data_frame", "payload": "secret-business-message"},
            {"t": 60.2, "event": "connection_lost"},
        ]
        scenario["expect"] = {}

        summary = replay.asyncio.run(replay.run(scenario))
        blob = json.dumps(summary)
        self.assertNotIn("secret-business-message", blob)
        self.assertTrue(
            any(entry["event"] == "data_frame_injected" for entry in summary["ledger"])
        )


if __name__ == "__main__":
    unittest.main()
