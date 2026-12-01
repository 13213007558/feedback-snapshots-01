"""Tests for offline signer configuration preflight checks."""

import unittest

from securesystemslib.exceptions import (
    SignerConfigChangedError,
    SignerPreflightError,
)
from securesystemslib.signer import (
    SIGNER_FOR_URI_SCHEME,
    Key,
    Signature,
    Signer,
    SSlibKey,
)
from securesystemslib.signer._preflight import validate_preflight

# Public ed25519 key material used as the "registered" identities.
PUBLIC_KEY_A = "8ae43d22b8e0fbf4a48fa3490d31b4d389114f5dc1039c918f075427f4100759"
PUBLIC_KEY_B = "beb75c268206554e963c45dcbf3c004140d1cb69bbfe9370ef736f19388c9b26"


def make_key(keyid: str, public: str) -> SSlibKey:
    return SSlibKey(keyid, "ed25519", "ed25519", {"public": public})


class CountingSigner(Signer):
    """Local provider double that records how often it is created.

    The counters are class attributes so tests can assert that preflight never
    reaches the provider, even when a preflight result is rejected later.
    """

    SCHEME = "counterkms"
    from_uri_calls: dict[str, int] = {}
    instantiated: dict[str, int] = {}

    def __init__(self, uri: str, public_key: Key):
        self.uri = uri
        self._public_key = public_key
        type(self).instantiated[uri] = type(self).instantiated.get(uri, 0) + 1

    @property
    def public_key(self) -> Key:
        return self._public_key

    @classmethod
    def from_priv_key_uri(
        cls,
        priv_key_uri: str,
        public_key: Key,
        secrets_handler=None,
        preflight=None,
    ) -> "CountingSigner":
        # Mirror built-in providers: direct factory calls also honor a
        # preflight result.
        validate_preflight(preflight, priv_key_uri, public_key, cls)
        cls.from_uri_calls[priv_key_uri] = cls.from_uri_calls.get(priv_key_uri, 0) + 1
        return cls(priv_key_uri, public_key)

    def sign(self, payload: bytes) -> Signature:
        return Signature(self.public_key.keyid, "00")


class OtherCountingSigner(CountingSigner):
    """Second provider double, used to detect provider registry changes."""

    SCHEME = "otherkms"


def config_for(project: str, keyid: str, public: str, provider="counterkms"):
    return {
        "uri": f"counterkms:projects/{project}/keys/{keyid}?keyid={keyid}",
        "provider": provider,
        "project": project,
        "keyid": keyid,
    }


class TestSignerPreflight(unittest.TestCase):
    def setUp(self):
        CountingSigner.from_uri_calls = {}
        CountingSigner.instantiated = {}
        OtherCountingSigner.from_uri_calls = {}
        OtherCountingSigner.instantiated = {}

        self.key_a = make_key("key-a", PUBLIC_KEY_A)
        self.key_b = make_key("key-b", PUBLIC_KEY_B)
        self.config_a = config_for("repo-a", "key-a", PUBLIC_KEY_A)
        self.config_b = config_for("repo-b", "key-b", PUBLIC_KEY_B)

        self.addCleanup(SIGNER_FOR_URI_SCHEME.pop, CountingSigner.SCHEME, None)
        self.addCleanup(SIGNER_FOR_URI_SCHEME.pop, OtherCountingSigner.SCHEME, None)
        SIGNER_FOR_URI_SCHEME[CountingSigner.SCHEME] = CountingSigner
        SIGNER_FOR_URI_SCHEME[OtherCountingSigner.SCHEME] = OtherCountingSigner

    def test_preflight_selects_provider_without_calling_it(self):
        """Preflight resolves the provider and reports offline unknowns."""
        check = Signer.preflight_from_config(self.config_a, self.key_a)

        self.assertEqual(check.provider, "CountingSigner")
        self.assertEqual(check.scheme, "counterkms")
        self.assertEqual(check.keyid, "key-a")
        self.assertEqual(check.uri, self.config_a["uri"])
        self.assertEqual(check.properties, {"keyid": "key-a", "project": "repo-a"})
        self.assertTrue(any("CountingSigner" in line for line in check.checks))
        self.assertTrue(any("was not fetched" in line for line in check.unverified))
        self.assertEqual(CountingSigner.from_uri_calls, {})
        self.assertEqual(CountingSigner.instantiated, {})

    def test_two_projects_same_provider_are_bound_separately(self):
        """Two configs using the same provider class keep distinct identities."""
        check_a = Signer.preflight_from_config(self.config_a, self.key_a)
        check_b = Signer.preflight_from_config(self.config_b, self.key_b)

        self.assertNotEqual(check_a.config_digest, check_b.config_digest)
        self.assertEqual(check_a.provider, check_b.provider)

        signer_a = Signer.from_priv_key_uri(
            self.config_a["uri"], self.key_a, preflight=check_a
        )
        signer_b = Signer.from_priv_key_uri(
            self.config_b["uri"], self.key_b, preflight=check_b
        )
        self.assertIs(signer_a.public_key, self.key_a)
        self.assertIs(signer_b.public_key, self.key_b)
        self.assertEqual(
            CountingSigner.from_uri_calls,
            {
                self.config_a["uri"]: 1,
                self.config_b["uri"]: 1,
            },
        )

    def test_missing_required_field_reports_field_and_skips_provider(self):
        """Missing public configuration fields fail preflight locally."""
        for missing in ("uri", "provider"):
            with self.subTest(missing=missing):
                config = dict(self.config_a)
                config.pop(missing)

                with self.assertRaises(SignerPreflightError) as ctx:
                    Signer.preflight_from_config(config, self.key_a)

                self.assertIn(missing, ctx.exception.errors)
                self.assertIn(missing, str(ctx.exception))
                self.assertEqual(CountingSigner.from_uri_calls, {})
                self.assertEqual(CountingSigner.instantiated, {})

    def test_mismatched_approved_identity_is_rejected(self):
        """Config keyid and URI keyid must match the approved public key."""
        config = dict(self.config_a)
        config["keyid"] = "key-b"
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight_from_config(config, self.key_a)
        self.assertIn("keyid", ctx.exception.errors)

        # An approved key with unchanged config is accepted.
        Signer.preflight(self.config_a["uri"], self.key_a, project="repo-a")

        # The URI naming a different key than the approved one is rejected.
        uri = self.config_a["uri"].replace("keyid=key-a", "keyid=key-b")
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight(uri, self.key_a, project="repo-a")
        self.assertIn("keyid", ctx.exception.errors)

    def test_project_mismatch_is_rejected(self):
        """The approved project must match the project declared in the URI."""
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight(self.config_a["uri"], self.key_a, project="repo-b")
        self.assertIn("project", ctx.exception.errors)
        self.assertIn("repo-a", ctx.exception.errors["project"])

    def test_provider_mismatch_is_rejected(self):
        """Config provider must match the provider selected by the URI."""
        config = dict(self.config_a)
        config["provider"] = "otherkms"
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight_from_config(config, self.key_a)
        self.assertIn("provider", ctx.exception.errors)

    def test_stale_preflight_after_reload_is_rejected_before_creation(self):
        """Reloading to another registered key invalidates the old result."""
        check = Signer.preflight_from_config(self.config_a, self.key_a)

        # "Reload" the service configuration to project B / key B.
        config = config_for("repo-b", "key-b", PUBLIC_KEY_B)

        with self.assertRaises(SignerConfigChangedError) as ctx:
            Signer.from_priv_key_uri(config["uri"], self.key_b, preflight=check)

        message = str(ctx.exception)
        self.assertIn("public key identity", message)
        self.assertIn("key-a", message)
        self.assertIn("key-b", message)
        self.assertEqual(CountingSigner.from_uri_calls, {})
        self.assertEqual(CountingSigner.instantiated, {})

        # Re-running preflight for the new configuration succeeds, and only
        # the approved provider/key is then created.
        new_check = Signer.preflight_from_config(config, self.key_b)
        signer = Signer.from_priv_key_uri(
            config["uri"], self.key_b, preflight=new_check
        )
        self.assertIs(signer.public_key, self.key_b)
        self.assertEqual(CountingSigner.from_uri_calls, {config["uri"]: 1})
        self.assertEqual(CountingSigner.instantiated, {config["uri"]: 1})

        # The old result still does not authorize the new configuration.
        with self.assertRaises(SignerConfigChangedError):
            Signer.from_priv_key_uri(config["uri"], self.key_b, preflight=check)
        self.assertEqual(CountingSigner.from_uri_calls, {config["uri"]: 1})

    def test_stale_preflight_after_provider_registry_change(self):
        """Changing the provider registered for a scheme invalidates results."""
        check = Signer.preflight_from_config(self.config_a, self.key_a)

        SIGNER_FOR_URI_SCHEME[CountingSigner.SCHEME] = OtherCountingSigner

        with self.assertRaises(SignerConfigChangedError) as ctx:
            Signer.from_priv_key_uri(self.config_a["uri"], self.key_a, preflight=check)
        self.assertIn("provider", str(ctx.exception))
        self.assertEqual(OtherCountingSigner.from_uri_calls, {})
        self.assertEqual(OtherCountingSigner.instantiated, {})

    def test_stale_preflight_after_key_material_change(self):
        """A different public key with the same keyid is still a mismatch."""
        check = Signer.preflight_from_config(self.config_a, self.key_a)
        other_material = make_key("key-a", PUBLIC_KEY_B)

        with self.assertRaises(SignerConfigChangedError):
            Signer.from_priv_key_uri(
                self.config_a["uri"], other_material, preflight=check
            )
        self.assertEqual(CountingSigner.from_uri_calls, {})

    def test_uri_without_identity_is_reported_as_unverified(self):
        """Missing URI identity information is an explicit offline unknown."""
        key = self.key_a
        check = Signer.preflight("counterkms:opaque-key", key)

        self.assertEqual(check.keyid, "key-a")
        self.assertTrue(
            any("cannot be confirmed offline" in line for line in check.unverified)
        )

    def test_identity_alias_and_provider_module(self):
        """Config may use identity and provider_module to pin the provider."""
        config = dict(self.config_a)
        config.pop("keyid")
        config["identity"] = "key-a"
        config["provider_module"] = CountingSigner.__module__
        check = Signer.prefight if False else Signer.preflight(config, self.key_a)
        self.assertEqual(check.keyid, "key-a")

        config["provider_module"] = "some.other.module"
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight(config, self.key_a)
        self.assertIn("provider_module", ctx.exception.errors)

    def test_identity_alias_in_uri(self):
        """URI query parameter identity is treated as the keyid."""
        uri = self.config_a["uri"].replace("keyid=key-a", "identity=key-a")
        check = Signer.preflight(uri, self.key_a, project="repo-a")
        self.assertEqual(check.properties["keyid"], "key-a")

        uri = self.config_a["uri"].replace("keyid=key-a", "identity=key-b")
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight(uri, self.key_a, project="repo-a")
        self.assertIn("keyid", ctx.exception.errors)

    def test_conflicting_identity_values_are_rejected(self):
        """Conflicting keyid/identity query parameters are a URI error."""
        uri = self.config_a["uri"] + "&identity=key-b"
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight(uri, self.key_a, project="repo-a")
        self.assertIn("uri", ctx.exception.errors)
        self.assertIn("conflicting", ctx.exception.errors["uri"])

    def test_unknown_scheme_reports_uri_error(self):
        """Unsupported schemes fail preflight without touching a provider."""
        with self.assertRaises(SignerPreflightError) as ctx:
            Signer.preflight("unknown:key", self.key_a)
        self.assertIn("uri", ctx.exception.errors)

    def test_direct_provider_factory_honors_preflight(self):
        """A provider called directly still rejects a stale result."""
        check = Signer.preflight_from_config(self.config_a, self.key_a)

        signer = CountingSigner.from_priv_key_uri(
            self.config_a["uri"], self.key_a, preflight=check
        )
        self.assertIs(signer.public_key, self.key_a)

        with self.assertRaises(SignerConfigChangedError):
            CountingSigner.from_priv_key_uri(
                self.config_b["uri"], self.key_b, preflight=check
            )
        self.assertEqual(CountingSigner.from_uri_calls, {self.config_a["uri"]: 1})

    def test_preflight_does_not_change_plain_creation_path(self):
        """Callers can still create a provider without a preflight result."""
        signer = Signer.from_priv_key_uri(self.config_a["uri"], self.key_a)
        self.assertIs(signer.public_key, self.key_a)
        signature = signer.sign(b"data")
        self.assertEqual(signature.keyid, "key-a")
        self.assertEqual(CountingSigner.from_uri_calls, {self.config_a["uri"]: 1})

    def test_preflight_is_immutable_and_hashable(self):
        """A preflight result cannot be mutated after approval."""
        check = Signer.preflight_from_config(self.config_a, self.key_a)
        with self.assertRaises(Exception):
            check.keyid = "key-b"  # type: ignore[misc]
        self.assertIsInstance(hash(check), int)


if __name__ == "__main__":
    unittest.main()
