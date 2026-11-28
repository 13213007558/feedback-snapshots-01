import unittest

from cachetools import LRUCache, cachedmethod
from cachetools import keys


class AccessRevoked(PermissionError):
    """Raised when a handle is used after its owner's access was revoked."""


def _owner_key(owner, /, *args, **kwargs):
    # Namespace every key by the owning instance, so two services that
    # share one cache cannot see each other's results for equal arguments.
    return (id(owner),) + keys.methodkey(owner, *args, **kwargs)


class CustomerService:
    """Two of these share a single cache, yet must stay isolated by owner."""

    shared_cache = LRUCache(maxsize=128)

    def __init__(self, label, backend):
        self.label = label
        self.backend = backend
        self.revoked = False

    @cachedmethod(lambda self: self.shared_cache, key=_owner_key)
    def fetch(self, customer_id):
        if self.revoked:
            raise AccessRevoked(f"{self.label}: access to customer data revoked")
        return self.backend.read(self.label, customer_id)

    def revoke_access(self):
        # Tear down every cached entry that belongs to this owner only.
        self.revoked = True
        prefix = (id(self),)
        for key in list(type(self).shared_cache):
            if key[:1] == prefix:
                del type(self).shared_cache[key]


class RecordingBackend:
    def __init__(self):
        self.reads = []

    def read(self, label, customer_id):
        self.reads.append((label, customer_id))
        return f"{label}:customer:{customer_id}"


class Handle:
    """A long-lived bound-method handle that remains valid until revoked."""

    def __init__(self, service):
        self.service = service
        self.bound_fetch = service.fetch

    def __call__(self, customer_id):
        if self.service.revoked:
            raise AccessRevoked(
                f"{self.service.label}: access to customer data revoked"
            )
        return self.bound_fetch(customer_id)


class SharedCacheOwnershipTest(unittest.TestCase):
    def setUp(self):
        CustomerService.shared_cache.clear()
        self.backend = RecordingBackend()
        self.alpha = CustomerService("alpha", self.backend)
        self.bravo = CustomerService("bravo", self.backend)
        # Handles are obtained up front and stay alive across revocation.
        self.alpha_handle = Handle(self.alpha)
        self.bravo_handle = Handle(self.bravo)
        self.customer = "cust-7"

    def test_default_methodkey_collides_across_owners(self):
        # Documents the hazard the owner-scoped key guards against: the
        # default method key discards the receiver, so identical arguments
        # produce the very same key for two distinct instances.
        self.assertEqual(
            keys.methodkey(self.alpha, self.customer),
            keys.methodkey(self.bravo, self.customer),
        )
        self.assertNotEqual(
            _owner_key(self.alpha, self.customer),
            _owner_key(self.bravo, self.customer),
        )

    def test_first_read_goes_to_backend_then_is_served_from_cache(self):
        result = self.alpha_handle(self.customer)
        self.assertEqual(result, "alpha:customer:cust-7")
        # A genuine backend read happened exactly once.
        self.assertEqual(self.backend.reads, [("alpha", "cust-7")])

        cached = self.alpha_handle(self.customer)
        self.assertEqual(cached, result)
        # The repeat call was a cache hit: no additional backend read.
        self.assertEqual(self.backend.reads, [("alpha", "cust-7")])

    def test_other_owner_same_args_keeps_its_own_hit(self):
        self.assertEqual(self.alpha_handle(self.customer), "alpha:customer:cust-7")
        self.assertEqual(self.bravo_handle(self.customer), "bravo:customer:cust-7")
        # Each owner read the backend once for the same customer id.
        self.assertEqual(
            self.backend.reads,
            [("alpha", "cust-7"), ("bravo", "cust-7")],
        )

        # Both are now independent cache hits despite equal arguments.
        self.backend.reads.clear()
        self.assertEqual(self.alpha_handle(self.customer), "alpha:customer:cust-7")
        self.assertEqual(self.bravo_handle(self.customer), "bravo:customer:cust-7")
        self.assertEqual(self.backend.reads, [])
        # The shared cache holds one distinct entry per owner.
        self.assertEqual(len(CustomerService.shared_cache), 2)

    def test_revoked_handle_stops_returning_its_cached_results(self):
        self.assertEqual(self.alpha_handle(self.customer), "alpha:customer:cust-7")
        self.assertEqual(self.bravo_handle(self.customer), "bravo:customer:cust-7")
        self.backend.reads.clear()

        self.alpha.revoke_access()

        # The old, previously saved bound-method handle now refuses.
        with self.assertRaises(AccessRevoked):
            self.alpha_handle(self.customer)
        # Revocation neither reads the backend nor leaks a stale value.
        self.assertEqual(self.backend.reads, [])
        # Alpha's cached entries were purged, bravo's survived.
        self.assertEqual(len(CustomerService.shared_cache), 1)
        self.assertIn(
            _owner_key(self.bravo, self.customer), CustomerService.shared_cache
        )
        self.assertNotIn(
            _owner_key(self.alpha, self.customer), CustomerService.shared_cache
        )

    def test_other_owner_hit_remains_after_revocation(self):
        self.assertEqual(self.alpha_handle(self.customer), "alpha:customer:cust-7")
        self.assertEqual(self.bravo_handle(self.customer), "bravo:customer:cust-7")
        self.backend.reads.clear()

        self.alpha.revoke_access()

        # Bravo's ordinary hit for the same arguments is still served.
        self.assertEqual(self.bravo_handle(self.customer), "bravo:customer:cust-7")
        self.assertEqual(self.backend.reads, [])

        # And alpha cannot come back through a fresh access either.
        with self.assertRaises(AccessRevoked):
            self.alpha.fetch(self.customer)


if __name__ == "__main__":
    unittest.main()
