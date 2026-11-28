"""Mutable policy governing which algorithms may still be *registered*.

Phasing an algorithm out only affects new registrations. Credentials already
stored remain usable for authentication for as long as they are not revoked;
that distinction lives here so the service never confuses "cannot register"
with "cannot use".
"""

from dataclasses import dataclass, field
from typing import Iterable, Set

from webauthn.helpers.cose import COSEAlgorithmIdentifier


@dataclass
class RegistrationPolicy:
    allowed_algs: Set[COSEAlgorithmIdentifier] = field(default_factory=set)

    @classmethod
    def default(cls) -> "RegistrationPolicy":
        return cls(
            allowed_algs={
                COSEAlgorithmIdentifier.ECDSA_SHA_256,
                COSEAlgorithmIdentifier.EDDSA,
                COSEAlgorithmIdentifier.ECDSA_SHA_512,
                COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
            }
        )

    def is_registration_allowed(self, alg: COSEAlgorithmIdentifier) -> bool:
        return alg in self.allowed_algs

    def disallow(self, alg: COSEAlgorithmIdentifier) -> None:
        """Tighten the policy by removing an algorithm from new registrations."""
        self.allowed_algs.discard(alg)

    def allow(self, alg: COSEAlgorithmIdentifier) -> None:
        self.allowed_algs.add(alg)

    def supported_pub_key_algs(
        self,
    ) -> Iterable[COSEAlgorithmIdentifier]:
        return tuple(sorted(self.allowed_algs, key=lambda alg: int(alg)))
