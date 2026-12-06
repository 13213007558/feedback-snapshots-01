from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2.base import Ctap2
from fido2.ctap2.config import Config
from fido2.hid import CAPABILITY, CTAPHID
from fido2.webauthn import Aaguid

# Both authenticators share the same model identity (AAGUID); they differ
# only in their locally enrolled credential.
MODEL_AAGUID = Aaguid(bytes.fromhex("00112233445566778899aabbccddeeff"))

CMD_GET_ASSERTION = 0x02
CMD_GET_INFO = 0x04
CMD_CONFIG = 0x0D
CONFIG_TOGGLE_ALWAYS_UV = 0x02


class InMemoryAuthenticator(CtapDevice):
    """Minimal in-memory CTAP2 authenticator with a locally enrolled identity."""

    def __init__(self, credential_id, always_uv=False):
        self.credential_id = credential_id
        self.always_uv = always_uv
        self.connected = True
        # "ok": respond normally
        # "drop_after": apply the toggle, then drop the connection
        # "drop_before": drop the connection before applying the toggle
        # "reject": explicitly refuse the toggle
        self.toggle_behavior = "ok"
        self.command_log = []

    @property
    def capabilities(self):
        return CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter([])

    def close(self):
        self.connected = False

    def _get_info(self):
        return {
            1: ["FIDO_2_0", "FIDO_2_1"],
            3: MODEL_AAGUID,
            4: {"authnrCfg": True, "alwaysUv": self.always_uv},
        }

    def _get_assertion(self, params):
        allow_list = params.get(3) or []
        if any(cred.get("id") == self.credential_id for cred in allow_list):
            return {
                1: {"type": "public-key", "id": self.credential_id},
                2: b"\x00" * 37,
                3: b"signature",
            }
        raise CtapError(CtapError.ERR.NO_CREDENTIALS)

    def _config(self, sub_cmd):
        if sub_cmd == CONFIG_TOGGLE_ALWAYS_UV:
            if self.toggle_behavior == "reject":
                raise CtapError(CtapError.ERR.NOT_ALLOWED)
            if self.toggle_behavior == "drop_before":
                self.connected = False
                raise OSError("connection lost before applying toggle")
            self.always_uv = not self.always_uv
            if self.toggle_behavior == "drop_after":
                self.connected = False
                raise OSError("connection lost before response")
            return
        raise CtapError(CtapError.ERR.INVALID_SUBCOMMAND)

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        if not self.connected:
            raise OSError("device disconnected")
        assert cmd == CTAPHID.CBOR
        ctap_cmd = data[0]
        params = cbor.decode(data[1:]) if len(data) > 1 else {}
        if ctap_cmd == CMD_CONFIG:
            sub_cmd = params.get(1)
            self.command_log.append((ctap_cmd, sub_cmd))
            self._config(sub_cmd)
            return b"\x00"
        self.command_log.append((ctap_cmd, None))
        if ctap_cmd == CMD_GET_INFO:
            return b"\x00" + cbor.encode(self._get_info())
        if ctap_cmd == CMD_GET_ASSERTION:
            return b"\x00" + cbor.encode(self._get_assertion(params))
        raise CtapError(CtapError.ERR.INVALID_COMMAND)


def make_verify(credential_id):
    """Verify the registered device via its locally enrolled credential."""

    def verify(ctap):
        try:
            ctap.get_assertion(
                "example.com",
                b"\x00" * 32,
                allow_list=[{"type": "public-key", "id": credential_id}],
            )
        except CtapError:
            return False
        return True

    return verify


def toggle_count(authenticator):
    return authenticator.command_log.count((CMD_CONFIG, CONFIG_TOGGLE_ALWAYS_UV))


def get_info_count(authenticator):
    return authenticator.command_log.count((CMD_GET_INFO, None))


def test_migration_reconnect_scenario():
    registered = InMemoryAuthenticator(credential_id=b"cred-registered")
    registered.toggle_behavior = "drop_after"
    impostor = InMemoryAuthenticator(credential_id=b"cred-other")
    verify = make_verify(b"cred-registered")

    # The admin console talks to whatever device sits at the old address.
    slot = {"device": registered}

    # Attempt 1: the toggle is applied, but the connection drops before the
    # response arrives, so the outcome is reported as unknown.
    config = Config(Ctap2(slot["device"]))
    result = config.set_always_uv(True, verify)
    assert result.status == Config.MigrationStatus.UNKNOWN
    assert result.info is None
    assert toggle_count(registered) == 1
    assert registered.always_uv is True

    # Attempt 2: a different authenticator of the same model now sits at the
    # old connection address; it must not receive a toggle.
    slot["device"] = impostor
    config = Config(Ctap2(slot["device"]))
    result = config.set_always_uv(True, verify)
    assert result.status == Config.MigrationStatus.DEVICE_CHANGED
    assert result.info is not None
    assert toggle_count(impostor) == 0
    assert impostor.always_uv is False

    # Attempt 3: the registered device is plugged back in at the old address;
    # the re-read GetInfo already shows the target state, so no second
    # toggle is sent.
    registered.connected = True
    slot["device"] = registered
    config = Config(Ctap2(slot["device"]))
    result = config.set_always_uv(True, verify)
    assert result.status == Config.MigrationStatus.ALREADY_SET
    assert result.info is not None
    assert result.info.options["alwaysUv"] is True
    assert toggle_count(registered) == 1
    assert get_info_count(registered) == 4
    assert get_info_count(impostor) == 2


def test_migration_completed():
    authenticator = InMemoryAuthenticator(credential_id=b"cred")
    config = Config(Ctap2(authenticator))
    result = config.set_always_uv(True, make_verify(b"cred"))
    assert result.status == Config.MigrationStatus.COMPLETED
    assert result.info is not None
    assert result.info.options["alwaysUv"] is True
    assert toggle_count(authenticator) == 1
    assert authenticator.always_uv is True


def test_migration_already_set():
    authenticator = InMemoryAuthenticator(credential_id=b"cred", always_uv=True)
    config = Config(Ctap2(authenticator))
    result = config.set_always_uv(True, make_verify(b"cred"))
    assert result.status == Config.MigrationStatus.ALREADY_SET
    assert toggle_count(authenticator) == 0
    assert authenticator.always_uv is True


def test_migration_rejected():
    authenticator = InMemoryAuthenticator(credential_id=b"cred")
    authenticator.toggle_behavior = "reject"
    config = Config(Ctap2(authenticator))
    result = config.set_always_uv(True, make_verify(b"cred"))
    assert result.status == Config.MigrationStatus.REJECTED
    assert toggle_count(authenticator) == 1
    assert authenticator.always_uv is False


def test_migration_resumed_after_lost_toggle():
    # The toggle command never reached the authenticator; re-running the
    # migration on the same device sends it again, now that the state is known.
    authenticator = InMemoryAuthenticator(credential_id=b"cred")
    authenticator.toggle_behavior = "drop_before"
    config = Config(Ctap2(authenticator))
    result = config.set_always_uv(True, make_verify(b"cred"))
    assert result.status == Config.MigrationStatus.UNKNOWN
    assert authenticator.always_uv is False

    authenticator.connected = True
    authenticator.toggle_behavior = "ok"
    config = Config(Ctap2(authenticator))
    result = config.set_always_uv(True, make_verify(b"cred"))
    assert result.status == Config.MigrationStatus.COMPLETED
    assert toggle_count(authenticator) == 2
    assert authenticator.always_uv is True


def test_migration_without_device_verification():
    authenticator = InMemoryAuthenticator(credential_id=b"cred")
    config = Config(Ctap2(authenticator))
    result = config.set_always_uv(True)
    assert result.status == Config.MigrationStatus.COMPLETED
    assert authenticator.always_uv is True
