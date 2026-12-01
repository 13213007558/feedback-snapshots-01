# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Local demo for the emergency-patch release time commitment.

It builds a small in-toto supply chain in a scratch directory:

  root layout (valid until 18:00)
    |-- step "build-one" -> sublayout (valid until 10:00)
    `-- step "build-two" -> sublayout (valid until 12:00)

All three layouts carry their own ``expires`` value. Verification is given a
single point in time through ``verification_time``; that instant is fixed when
verification starts and is reused for the root layout and both recursively
verified sublayouts.

A controllable wall clock (``FakeClock``) stands in for the real clock. The
scenarios show:

  1. First check initiated at 09:00, with the clock crossing 10:00 while the
     run is in progress: it still passes, because every layout is judged
     against the fixed 09:00 instant rather than the moving clock.
  2. Re-initiated at 11:00: it fails on the sublayout that expired at 10:00,
     and the error names both its expiration and the committed verification
     time, making it obvious which time was used.
  3. The same 11:00 run with an approval window of [08:00, 10:00] is rejected
     by the window even though the layout itself is still valid.
  4. An old project that passes no verification time keeps using the current
     wall clock (legacy behavior).
"""

import os
import shutil
import tempfile
from datetime import datetime, timezone
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import ed25519
from securesystemslib.signer import CryptoSigner

from in_toto.exceptions import ApprovalWindowError, LayoutExpiredError
from in_toto.models.layout import SUBLAYOUT_LINK_DIR_FORMAT, Layout, Step
from in_toto.models.link import FILENAME_FORMAT
from in_toto.models.metadata import Metablock
from in_toto import verifylib

ROOT_EXPIRES = "2026-12-01T18:00:00Z"
SUBLAYOUTS = [
    ("build-one", "2026-12-01T10:00:00Z"),
    ("build-two", "2026-12-01T12:00:00Z"),
]


def utc(hour, minute=0):
    return datetime(2026, 12, 1, hour, minute, tzinfo=timezone.utc)


class FakeDateTime(datetime):
    """A ``datetime`` subclass whose ``now`` reads a controllable clock."""

    @classmethod
    def now(cls, tz=None):
        return clock.current


class FakeClock:
    """Stand-in for the module level ``datetime`` used by verifylib.

    Replacing ``verifylib.datetime.datetime`` with ``FakeDateTime`` keeps
    ``isinstance`` checks valid (FakeDateTime subclasses datetime) while
    letting the demo control what ``now`` returns.
    """

    datetime = FakeDateTime


clock = FakeClock()
clock.current = utc(0)


def make_signer():
    return CryptoSigner(ed25519.Ed25519PrivateKey.generate())


def public_key_dict(signer):
    """Return the legacy in-toto public key dict, including the keyid."""
    key = signer.public_key.to_dict()
    key["keyid"] = signer.public_key.keyid
    return key


def build_supply_chain(work_dir):
    """Create root layout and two empty sublayouts in ``work_dir``."""
    owner = make_signer()
    functionaries = [make_signer(), make_signer()]

    root_keys = {
        signer.public_key.keyid: public_key_dict(signer)
        for signer in functionaries
    }
    root_layout = Metablock(
        signed=Layout(
            expires=ROOT_EXPIRES,
            keys=root_keys,
            steps=[
                Step(
                    name=name,
                    pubkeys=[signer.public_key.keyid],
                )
                for (name, _), signer in zip(SUBLAYOUTS, functionaries)
            ],
        )
    )
    root_layout.create_signature(owner)
    root_layout.dump(os.path.join(work_dir, "root.layout"))

    for (name, expires), signer in zip(SUBLAYOUTS, functionaries):
        link_dir = SUBLAYOUT_LINK_DIR_FORMAT.format(
            name=name, keyid=signer.public_key.keyid
        )
        os.mkdir(os.path.join(work_dir, link_dir))

        sublayout = Metablock(signed=Layout(expires=expires))
        sublayout.create_signature(signer)
        sublayout.dump(
            os.path.join(
                work_dir,
                FILENAME_FORMAT.format(
                    step_name=name, keyid=signer.public_key.keyid
                ),
            )
        )

    return {
        owner.public_key.keyid: public_key_dict(owner)
    }


def run_verification(work_dir, root_keys, verification_time, window=None):
    metadata = Metablock.load(os.path.join(work_dir, "root.layout"))
    return verifylib.in_toto_verify(
        metadata,
        root_keys,
        link_dir_path=work_dir,
        verification_time=verification_time,
        approval_window=window,
        persist_inspection_links=False,
    )


def report(title, ok, detail):
    status = "PASS" if ok else "REJECT"
    print(f"[{status}] {title}")
    for line in detail.splitlines():
        print(f"       {line}")
    print()


def main():
    work_dir = tempfile.mkdtemp(prefix="in-toto-release-window-")
    print(f"Building sample supply chain in {work_dir}\n")
    root_keys = build_supply_chain(work_dir)

    # Scenario 1: check starts at 09:00. While the run is in progress (here
    # simulated by flipping the wall clock as soon as link metadata is read,
    # which happens after the verification time was already fixed) it crosses
    # 10:00, the first sublayout's expiration, and reads 11:00. The fixed
    # 09:00 instant is reused for every layout, so the run passes even though
    # the wall clock has since moved past an expiration.
    original_load_links = verifylib.load_links_for_layout

    def load_links_with_clock_jump(*args, **kwargs):
        if clock.current == utc(9):
            clock.current = utc(11)
            print("       (wall clock advanced to 11:00 during the check)")
        return original_load_links(*args, **kwargs)

    clock.current = utc(9)
    try:
        with patch(
            "in_toto.verifylib.datetime.datetime", FakeDateTime
        ), patch(
            "in_toto.verifylib.load_links_for_layout",
            load_links_with_clock_jump,
        ):
            run_verification(
                work_dir, root_keys, verification_time=utc(9).isoformat()
            )
        report(
            "first run initiated at 09:00, clock crosses 10:00 mid-check",
            True,
            "root layout and both sublayouts evaluated at the fixed 09:00"
            " instant; the 11:00 wall clock reading is ignored",
        )
    except Exception as e:  # noqa: BLE001
        report(
            "first run initiated at 09:00, clock crosses 10:00 mid-check",
            False,
            f"unexpected failure: {type(e).__name__}: {e}",
        )

    # Scenario 2: re-initiate at 11:00. The first sublayout expired at 10:00,
    # so the run is rejected; the message shows both times in play.
    clock.current = utc(11)
    try:
        run_verification(
            work_dir, root_keys, verification_time=utc(11).isoformat()
        )
        report("re-initiated at 11:00", True, "unexpectedly passed")
    except LayoutExpiredError as e:
        report(
            "re-initiated at 11:00",
            False,
            f"{type(e).__name__}: {e}",
        )
    except Exception as e:  # noqa: BLE001
        report("re-initiated at 11:00", False, f"{type(e).__name__}: {e}")

    # Scenario 3: at 11:00 the layouts are otherwise acceptable, but the
    # approval window only permits releases between 08:00 and 10:00.
    try:
        run_verification(
            work_dir,
            root_keys,
            verification_time=utc(11).isoformat(),
            window=(utc(8).isoformat(), utc(10).isoformat()),
        )
        report(
            "11:00 run narrowed by approval window",
            True,
            "unexpectedly passed",
        )
    except ApprovalWindowError as e:
        report(
            "11:00 run narrowed by approval window",
            False,
            f"{type(e).__name__}: {e}",
        )

    # Scenario 4: no fixed time means the current wall clock is used (legacy
    # behavior for old projects). Advance the clock past the root expiration.
    clock.current = utc(19)
    try:
        with patch(
            "in_toto.verifylib.datetime.datetime", FakeDateTime
        ):
            run_verification(work_dir, root_keys, verification_time=None)
        report(
            "legacy run without a fixed time at 19:00",
            True,
            "unexpectedly passed",
        )
    except LayoutExpiredError as e:
        report(
            "legacy run without a fixed time at 19:00",
            False,
            f"{type(e).__name__}: {e} (checked against the wall clock)",
        )

    shutil.rmtree(work_dir)


if __name__ == "__main__":
    main()
