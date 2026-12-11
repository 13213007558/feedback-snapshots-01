import http
import unittest

from websockets.config import (
    Rejection,
    SubprotocolConfig,
    SubprotocolSnapshot,
    make_rejection,
)
from websockets.datastructures import Headers
from websockets.http11 import Request, Response


def make_request(*subprotocols):
    headers = Headers()
    for subprotocol in subprotocols:
        headers["Sec-WebSocket-Protocol"] = subprotocol
    return Request("/", headers)


class SubprotocolSnapshotTests(unittest.TestCase):
    def test_attributes(self):
        snapshot = SubprotocolSnapshot(3, ("chat",))
        self.assertEqual(snapshot.generation, 3)
        self.assertEqual(snapshot.subprotocols, ("chat",))

    def test_frozen(self):
        snapshot = SubprotocolSnapshot(3, ("chat",))
        with self.assertRaises(AttributeError):
            snapshot.generation = 4

    def test_equality(self):
        self.assertEqual(
            SubprotocolSnapshot(1, ("chat",)),
            SubprotocolSnapshot(1, ("chat",)),
        )


class SubprotocolConfigTests(unittest.TestCase):
    def test_initial_snapshot(self):
        config = SubprotocolConfig(["chat", "superchat"])
        self.assertEqual(
            config.snapshot(),
            SubprotocolSnapshot(1, ("chat", "superchat")),
        )

    def test_initial_none(self):
        config = SubprotocolConfig()
        self.assertIsNone(config.current.subprotocols)
        self.assertEqual(config.generation, 1)

    def test_initial_list_is_copied(self):
        subprotocols = ["chat"]
        config = SubprotocolConfig(subprotocols)
        subprotocols.append("superchat")
        self.assertEqual(config.subprotocols, ("chat",))

    def test_initial_validation(self):
        with self.assertRaises(TypeError):
            SubprotocolConfig("chat")

    def test_update(self):
        config = SubprotocolConfig(["chat"])
        snapshot = config.update(["superchat"])
        self.assertEqual(snapshot, SubprotocolSnapshot(2, ("superchat",)))
        self.assertEqual(config.subprotocols, ("superchat",))

    def test_update_to_none(self):
        config = SubprotocolConfig(["chat"])
        self.assertIsNone(config.update(None).subprotocols)

    def test_update_validation(self):
        config = SubprotocolConfig(["chat"])
        with self.assertRaises(ValueError):
            config.update(["invalid subprotocol"])
        # The configuration is unchanged.
        self.assertEqual(config.subprotocols, ("chat",))
        self.assertEqual(config.generation, 1)

    def test_snapshot_is_immutable_across_updates(self):
        config = SubprotocolConfig(["chat"])
        snapshot = config.snapshot()
        config.update(["superchat"])
        self.assertEqual(snapshot.subprotocols, ("chat",))
        self.assertEqual(snapshot.generation, 1)

    def test_rollback(self):
        config = SubprotocolConfig(["chat"])
        config.update(["superchat"])
        snapshot = config.rollback()
        self.assertEqual(snapshot, SubprotocolSnapshot(3, ("chat",)))
        self.assertEqual(config.subprotocols, ("chat",))

    def test_rollback_multiple(self):
        config = SubprotocolConfig(["chat"])
        config.update(["superchat"])
        config.update(["otherchat"])
        config.rollback()
        self.assertEqual(config.subprotocols, ("superchat",))
        config.rollback()
        self.assertEqual(config.subprotocols, ("chat",))

    def test_rollback_without_update(self):
        config = SubprotocolConfig()
        with self.assertRaises(ValueError):
            config.rollback()

    def test_rollback_after_update_to_none(self):
        config = SubprotocolConfig(["chat"])
        config.update(None)
        self.assertIsNone(config.subprotocols)
        self.assertEqual(config.rollback().subprotocols, ("chat",))


class RejectionTests(unittest.TestCase):
    def test_make_rejection_with_exception(self):
        request = make_request("chat", "superchat")
        response = Response(400, "Bad Request", Headers(), b"nope\n")
        exception = ValueError("bad subprotocol")
        rejection = make_rejection(
            request, response, exception, SubprotocolSnapshot(2, ("chat",)), ("h", 1)
        )
        self.assertIsInstance(rejection, Rejection)
        self.assertEqual(rejection.status_code, 400)
        self.assertEqual(rejection.reason, "bad subprotocol")
        self.assertEqual(rejection.requested_subprotocols, ("chat", "superchat"))
        self.assertEqual(rejection.allowed_subprotocols, ("chat",))
        self.assertEqual(rejection.generation, 2)
        self.assertEqual(rejection.remote_address, ("h", 1))
        self.assertIsInstance(rejection.timestamp, float)

    def test_make_rejection_without_exception(self):
        request = make_request("chat")
        response = Response(403, "Forbidden", Headers(), b"Not allowed.\n")
        rejection = make_rejection(
            request, response, None, SubprotocolSnapshot(1, None), None
        )
        self.assertEqual(rejection.reason, "Not allowed.")
        self.assertEqual(rejection.requested_subprotocols, ("chat",))
        self.assertIsNone(rejection.allowed_subprotocols)
        self.assertIsNone(rejection.remote_address)

    def test_make_rejection_without_request(self):
        response = Response(
            http.HTTPStatus.SERVICE_UNAVAILABLE,
            "Service Unavailable",
            Headers(),
            b"",
        )
        rejection = make_rejection(
            None, response, None, SubprotocolSnapshot(1, ("chat",)), None
        )
        self.assertEqual(rejection.status_code, 503)
        self.assertEqual(rejection.requested_subprotocols, ())
