# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  usage_policy.py

<Purpose>
  Usage-aware persistence and candidate selection for link metadata of
  same-named steps.

  Release pipelines and local ``in-toto-mock`` rehearsals may both produce
  link records for a step with the same name and, in a review directory,
  even the same authorized functionary key. The optional ``Link.usage``
  label distinguishes formal deliveries (``"formal"``) from rehearsal
  records (``"drill"``).

  This module provides the persistence and candidate-selection stage of the
  usage isolation:

    - deterministic archival of candidates under unique names together with
      an order-independent content manifest,
    - per-candidate evaluation against an explicit :class:`UsagePolicy` and
      the keys registered in a layout (signature and source authorization),
    - order-independent selection of the candidates allowed for formal use,
    - staging of selected candidates under the canonical
      ``<step>.<keyid-prefix>.link`` names expected by
      ``in-toto-verify``.

  The stock verification entry point (``in_toto.verifylib.in_toto_verify``
  and the ``in-toto-verify`` CLI) is unchanged: records without a usage
  field are still loaded and verified through the regular code path.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import logging
import shutil
import sys
from pathlib import Path
from typing import Any, Optional, Sequence

from in_toto.models.layout import Layout
from in_toto.models.link import FILENAME_FORMAT, USAGE_FORMAL, Link
from in_toto.models.metadata import Envelope, Metadata

# Module logger inherits the configured "in_toto" base logger.
LOG = logging.getLogger("in_toto.usage_policy")

CANDIDATES_DIRNAME = "candidates"
MANIFEST_FILENAME = "archive-manifest.json"
LINK_SUFFIX = ".link"
MANIFEST_VERSION = 1


class UsageSelectionError(Exception):
    """Raised when usage-based candidate selection or staging is impossible."""


@dataclasses.dataclass(frozen=True)
class UsagePolicy:
    """Explicit policy deciding which usage labels may serve a formal step.

    Attributes:
        allowed_usages: Usage labels accepted for formal candidate selection.
        allow_untagged: Accept legacy links that carry no usage field.
        verify_signatures: Verify candidate signatures with layout keys and
            require the signing source to be registered for the step.
    """

    allowed_usages: tuple[str, ...] = (USAGE_FORMAL,)
    allow_untagged: bool = False
    verify_signatures: bool = True

    @classmethod
    def create(
        cls,
        allowed_usages: Optional[Sequence[str]] = None,
        allow_untagged: bool = False,
        verify_signatures: bool = True,
    ) -> "UsagePolicy":
        """Create a policy from a label or an iterable of allowed labels."""
        if allowed_usages is None:
            labels: tuple[str, ...] = (USAGE_FORMAL,)
        elif isinstance(allowed_usages, str):
            labels = (allowed_usages,)
        else:
            labels = tuple(allowed_usages)

        labels = tuple(label for label in labels if label)
        if not labels:
            raise ValueError(
                "UsagePolicy requires at least one allowed usage label"
            )

        return cls(
            allowed_usages=labels,
            allow_untagged=allow_untagged,
            verify_signatures=verify_signatures,
        )

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable policy representation."""
        return {
            "allowed_usages": list(self.allowed_usages),
            "allow_untagged": self.allow_untagged,
            "verify_signatures": self.verify_signatures,
        }


@dataclasses.dataclass
class CandidateInfo:
    """Factual metadata read directly from a candidate link file."""

    path: str
    sha256: Optional[str]
    step_name: Optional[str]
    usage: Optional[str]
    signer_keyids: list[str]
    payload_type: Optional[str]
    load_error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable representation."""
        return dataclasses.asdict(self)


@dataclasses.dataclass
class CandidateEvaluation:
    """Selection result and human-/machine-readable rationale for one file."""

    candidate_id: str
    path: str
    archived_name: str
    sha256: Optional[str]
    step_name: Optional[str]
    usage: Optional[str]
    signer_keyids: list[str]
    signature_verified_keyid: Optional[str]
    source_registered: Optional[bool]
    accepted: bool
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable representation."""
        return dataclasses.asdict(self)


@dataclasses.dataclass
class SelectionDecision:
    """Complete, deterministic candidate selection for one step."""

    archive_dir: str
    step_name: str
    policy: dict[str, Any]
    layout_source: Optional[str]
    candidates: list[CandidateEvaluation]
    selected: list[CandidateEvaluation]

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable decision including every candidate rationale."""
        return {
            "archive_dir": self.archive_dir,
            "step_name": self.step_name,
            "policy": self.policy,
            "layout": self.layout_source,
            "candidate_count": len(self.candidates),
            "selected_count": len(self.selected),
            "selected": [candidate.to_dict() for candidate in self.selected],
            "candidates": [
                candidate.to_dict() for candidate in self.candidates
            ],
        }


def sha256_file(path: str | Path) -> str:
    """Return the hex SHA-256 digest of a file's bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def signature_keyids(metadata: Metadata) -> list[str]:
    """Return the keyids of all signatures carried by a metadata container."""
    if isinstance(metadata, Envelope):
        return [str(keyid) for keyid in metadata.signatures.keys()]

    return [
        str(signature["keyid"])
        for signature in metadata.signatures
        if isinstance(signature, dict) and signature.get("keyid")
    ]


def inspect_candidate(path: str | Path) -> CandidateInfo:
    """Load a candidate file and extract its step, usage and signer keyids.

    Unreadable or invalid files are reported via ``load_error`` instead of
    raising, so that diagnostics for the remaining candidates are preserved.
    """
    candidate_path = Path(path)

    try:
        digest = sha256_file(candidate_path)
    except OSError as exc:
        return CandidateInfo(
            str(candidate_path),
            None,
            None,
            None,
            [],
            None,
            f"cannot read file: {type(exc).__name__}: {exc}",
        )

    try:
        metadata = Metadata.load(candidate_path)
    except Exception as exc:  # noqa: BLE001
        return CandidateInfo(
            str(candidate_path),
            digest,
            None,
            None,
            [],
            None,
            f"cannot load metadata: {type(exc).__name__}: {exc}",
        )

    payload = metadata.get_payload()
    keyids = signature_keyids(metadata)

    if isinstance(payload, Link):
        return CandidateInfo(
            str(candidate_path),
            digest,
            payload.name,
            payload.usage,
            keyids,
            payload.type_,
        )

    return CandidateInfo(
        str(candidate_path),
        digest,
        None,
        None,
        keyids,
        getattr(payload, "type_", None),
        f"payload type '{getattr(payload, 'type_', None)}' is not a Link",
    )


def load_layout(layout: Any) -> Optional[Layout]:
    """Resolve a Layout object, Metadata container or path to a Layout."""
    if layout is None:
        return None

    if isinstance(layout, Layout):
        return layout

    if isinstance(layout, Metadata):
        payload = layout.get_payload()
        if not isinstance(payload, Layout):
            raise UsageSelectionError(
                "passed metadata does not contain a Layout payload"
            )
        return payload

    layout_metadata = Metadata.load(str(layout))
    payload = layout_metadata.get_payload()
    if not isinstance(payload, Layout):
        raise UsageSelectionError(
            f"layout path '{layout}' does not contain a Layout payload"
        )
    return payload


def _authorization_reason(
    layout: Layout, step_name: str, signer_keyids: Sequence[str]
) -> tuple[Optional[str], str]:
    """Mirror verifylib's authorized-key/subkey check for candidate sources.

    Returns the authorized keyid (or None) and a human-readable rationale.
    """
    step = layout.get_step_by_name(step_name)
    if step is None:
        return None, f"layout defines no step named '{step_name}'"

    main_key_for_subkey: dict[str, str] = {}
    for main_key in layout.keys.values():
        for sub_keyid in (main_key.get("subkeys") or {}):
            main_key_for_subkey[str(sub_keyid)] = str(main_key.get("keyid"))

    for signer_keyid in signer_keyids:
        for authorized_keyid in step.pubkeys:
            authorized_key = layout.keys.get(authorized_keyid)

            if authorized_key is not None and signer_keyid == authorized_keyid:
                return (
                    authorized_keyid,
                    f"source key '{signer_keyid[:8]}' is a registered"
                    f" functionary authorized for step '{step_name}'",
                )

            if (
                main_key_for_subkey.get(signer_keyid) == authorized_keyid
            ):
                return (
                    authorized_keyid,
                    f"source key '{signer_keyid[:8]}' is an authorized"
                    f" subkey of functionary '{authorized_keyid[:8]}'"
                    f" for step '{step_name}'",
                )

            if (
                authorized_key is not None
                and signer_keyid in (authorized_key.get("subkeys") or {})
            ):
                return (
                    authorized_keyid,
                    f"source key '{signer_keyid[:8]}' is a subkey of"
                    f" authorized functionary '{authorized_keyid[:8]}'"
                    f" for step '{step_name}'",
                )

    short_ids = [keyid[:8] for keyid in signer_keyids]
    return (
        None,
        f"source key(s) {short_ids} are not registered or authorized for"
        f" step '{step_name}' (unregistered source)",
    )


def evaluate_candidate(
    path: str | Path,
    *,
    step_name: str,
    policy: UsagePolicy,
    layout: Optional[Layout] = None,
    candidate_id: Optional[str] = None,
    archived_name: Optional[str] = None,
) -> CandidateEvaluation:
    """Evaluate one candidate file against a step and explicit usage policy.

    Every decision is accompanied by a list of rationale strings so that a
    reviewer can reconstruct why a candidate was selected or rejected.
    """
    candidate_path = Path(path)
    display_name = archived_name or candidate_path.name
    evaluation_id = candidate_id or candidate_path.stem
    reasons: list[str] = []

    info = inspect_candidate(candidate_path)

    if info.load_error is not None:
        reasons.append(info.load_error)
        reasons.append("REJECTED: candidate metadata could not be read")
        return CandidateEvaluation(
            evaluation_id,
            str(candidate_path),
            display_name,
            info.sha256,
            info.step_name,
            info.usage,
            info.signer_keyids,
            None,
            None,
            False,
            reasons,
        )

    if info.payload_type != "link":
        reasons.append(
            f"candidate payload type is '{info.payload_type}', expected 'link'"
        )
        reasons.append("REJECTED: only Link candidates are eligible")
        return CandidateEvaluation(
            evaluation_id,
            str(candidate_path),
            display_name,
            info.sha256,
            info.step_name,
            info.usage,
            info.signer_keyids,
            None,
            None,
            False,
            reasons,
        )

    if info.step_name != step_name:
        reasons.append(
            f"link step name '{info.step_name}' does not match requested"
            f" step '{step_name}'"
        )
        reasons.append("REJECTED: candidate belongs to a different step")
        return CandidateEvaluation(
            evaluation_id,
            str(candidate_path),
            display_name,
            info.sha256,
            info.step_name,
            info.usage,
            info.signer_keyids,
            None,
            None,
            False,
            reasons,
        )

    # --- Usage policy (the primary same-named-candidate discriminator) ---
    if info.usage is None:
        reasons.append(
            "link carries no usage field (legacy record without usage"
            " metadata)"
        )
        usage_allowed = policy.allow_untagged
        if usage_allowed:
            reasons.append(
                "policy allows untagged legacy candidates"
                " (allow_untagged=true)"
            )
        else:
            reasons.append(
                f"explicit usage policy allows {list(policy.allowed_usages)}"
                " only; untagged legacy candidate is not selectable"
            )
    elif info.usage in policy.allowed_usages:
        reasons.append(
            f"usage '{info.usage}' matches allowed usages"
            f" {list(policy.allowed_usages)}"
        )
        usage_allowed = True
    else:
        reasons.append(
            f"usage '{info.usage}' is outside allowed usages"
            f" {list(policy.allowed_usages)}; same-named rehearsal/drill"
            " candidate is not a permitted formal use"
        )
        usage_allowed = False

    # --- Cryptographic signature check against layout-registered keys ---
    verified_keyid: Optional[str] = None
    if policy.verify_signatures and layout is not None:
        metadata = Metadata.load(candidate_path)
        for keyid, key_dict in layout.keys.items():
            try:
                metadata.verify_signature(key_dict)
            except Exception:  # noqa: BLE001
                continue
            verified_keyid = keyid
            reasons.append(
                f"signature verifies under layout-registered key"
                f" '{keyid[:8]}'"
            )
            break

        if verified_keyid is None:
            reasons.append(
                "signature does not verify under any key registered in the"
                " layout"
            )
    elif layout is None:
        reasons.append(
            "no layout provided; signature and source registration were not"
            " checked"
        )

    # --- Source registration / step authorization ---
    source_registered: Optional[bool] = None
    if layout is not None:
        authorized_keyid, authorization_reason = _authorization_reason(
            layout, step_name, info.signer_keyids
        )
        source_registered = authorized_keyid is not None
        reasons.append(authorization_reason)

    accepted = (
        usage_allowed
        and (
            not policy.verify_signatures
            or layout is None
            or verified_keyid is not None
        )
        and (layout is None or source_registered is True)
    )

    if accepted:
        reasons.append(
            "SELECTED: candidate is a permitted formal use and passes the"
            " configured trust checks"
        )
    else:
        reasons.append(
            "REJECTED: candidate does not satisfy the explicit selection"
            " policy"
        )

    return CandidateEvaluation(
        evaluation_id,
        str(candidate_path),
        display_name,
        info.sha256,
        info.step_name,
        info.usage,
        info.signer_keyids,
        verified_keyid,
        source_registered,
        accepted,
        reasons,
    )


def iter_archive_candidate_files(archive_dir: str | Path) -> list[Path]:
    """List candidate link files in an archive deterministically."""
    root = Path(archive_dir)
    candidates_root = root / CANDIDATES_DIRNAME
    search_root = candidates_root if candidates_root.is_dir() else root
    return sorted(
        path
        for path in search_root.rglob(f"*{LINK_SUFFIX}")
        if path.is_file()
    )


def select_for_step(
    archive_dir: str | Path,
    step_name: str,
    policy: Optional[UsagePolicy] = None,
    layout: Any = None,
) -> SelectionDecision:
    """Scan an archive and select the candidates allowed for ``step_name``.

    Evaluation is a pure per-file decision and all output lists are sorted
    deterministically, so the result does not depend on the order in which
    records were archived or on filesystem directory iteration order.
    """
    active_policy = policy or UsagePolicy()
    layout_object = load_layout(layout)

    layout_source: Optional[str]
    if layout is None:
        layout_source = None
    elif isinstance(layout, (str, Path)):
        layout_source = str(layout)
    elif isinstance(layout, Layout):
        layout_source = "<Layout object>"
    else:
        layout_source = type(layout).__name__

    evaluations = [
        evaluate_candidate(
            candidate_path,
            step_name=step_name,
            policy=active_policy,
            layout=layout_object,
        )
        for candidate_path in iter_archive_candidate_files(archive_dir)
    ]

    evaluations.sort(
        key=lambda evaluation: (
            evaluation.archived_name,
            evaluation.sha256 or "",
            evaluation.path,
        )
    )

    selected = [evaluation for evaluation in evaluations if evaluation.accepted]
    selected.sort(
        key=lambda evaluation: (
            evaluation.signature_verified_keyid
            or (
                evaluation.signer_keyids[0]
                if evaluation.signer_keyids
                else ""
            ),
            evaluation.sha256 or "",
        )
    )

    return SelectionDecision(
        archive_dir=str(Path(archive_dir).resolve()),
        step_name=step_name,
        policy=active_policy.to_dict(),
        layout_source=layout_source,
        candidates=evaluations,
        selected=selected,
    )


def stage_selected(
    decision: SelectionDecision, dest_dir: str | Path
) -> list[str]:
    """Copy selected candidates to ``dest_dir`` with canonical link names.

    The resulting directory is directly consumable by
    ``in_toto-verify --link-dir``. A collision of distinct selected
    candidates for the same step/keyid is an error instead of silently
    overwriting evidence.
    """
    destination = Path(dest_dir)
    destination.mkdir(parents=True, exist_ok=True)

    staged_paths: list[str] = []
    for candidate in decision.selected:
        keyid = candidate.signature_verified_keyid
        if keyid is None and candidate.signer_keyids:
            keyid = candidate.signer_keyids[0]

        if not keyid:
            raise UsageSelectionError(
                f"selected candidate '{candidate.path}' carries no signer"
                " keyid; cannot derive canonical link filename"
            )

        canonical_name = FILENAME_FORMAT.format(
            step_name=decision.step_name, keyid=keyid
        )
        target = destination / canonical_name

        if target.exists() and sha256_file(target) != candidate.sha256:
            raise UsageSelectionError(
                f"canonical destination '{target}' already holds different"
                " content; multiple selected candidates map to the same"
                " step/keyid"
            )

        shutil.copyfile(candidate.path, target)
        staged_paths.append(str(target))

    return staged_paths


def build_archive(
    archive_dir: str | Path,
    entries: Sequence[dict[str, Any]],
    ordered_record_ids: Sequence[str],
) -> dict[str, Any]:
    """Archive candidate records in the given order with unique names.

    Each entry must contain ``record_id``, ``source`` and optionally
    ``role``. Records are copied to
    ``<archive_dir>/candidates/<index>__<record_id>__<step>__<keyid8>.link``
    and an ``archive-manifest.json`` records content hashes and extracted
    usage/key information. The numeric prefix reflects the requested
    archival order; selection itself is order-independent.
    """
    archive = Path(archive_dir)
    candidates_dir = archive / CANDIDATES_DIRNAME
    candidates_dir.mkdir(parents=True, exist_ok=True)

    entries_by_id = {entry["record_id"]: entry for entry in entries}
    missing = [rid for rid in ordered_record_ids if rid not in entries_by_id]
    if missing:
        raise UsageSelectionError(
            f"archival order references unknown record ids: {missing}"
        )

    manifest_entries: list[dict[str, Any]] = []
    for order_index, record_id in enumerate(ordered_record_ids):
        entry = entries_by_id[record_id]
        source = Path(entry["source"])
        info = inspect_candidate(source)

        keyid_prefix = (
            info.signer_keyids[0][:8] if info.signer_keyids else "unsigned"
        )
        step_label = info.step_name or "unknown-step"
        archived_name = (
            f"{order_index:02d}__{record_id}__{step_label}__"
            f"{keyid_prefix}{LINK_SUFFIX}"
        )
        target = candidates_dir / archived_name
        shutil.copyfile(source, target)

        manifest_entries.append(
            {
                "order_index": order_index,
                "record_id": record_id,
                "role": entry.get("role", record_id),
                "source": str(source.resolve()),
                "archived_name": archived_name,
                "sha256": info.sha256 or sha256_file(target),
                "step_name": info.step_name,
                "usage": info.usage,
                "signer_keyids": info.signer_keyids,
                "payload_type": info.payload_type,
            }
        )

    manifest = {
        "manifest_version": MANIFEST_VERSION,
        "archive": str(archive.resolve()),
        "order": list(ordered_record_ids),
        "candidates": manifest_entries,
    }
    manifest_path = archive / MANIFEST_FILENAME
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def read_manifest(archive_dir: str | Path) -> dict[str, Any]:
    """Load an archive manifest written by :func:`build_archive`."""
    manifest_path = Path(archive_dir) / MANIFEST_FILENAME
    with open(manifest_path, encoding="utf-8") as handle:
        return json.load(handle)


def create_parser() -> argparse.ArgumentParser:
    """Build the diagnostic/selection CLI parser."""
    parser = argparse.ArgumentParser(
        prog="python -m in_toto.usage_policy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=(
            "Inspect archived in-toto link candidates and select those allowed"
            " by an explicit delivery-usage policy. Selection writes a"
            " machine-readable decision with per-candidate rationale and can"
            " stage canonical link files for 'in-toto-verify'."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    select_parser = subparsers.add_parser(
        "select", help="select formal-use candidates from an archive"
    )
    select_parser.add_argument(
        "--archive", required=True, metavar="<dir>", help="archive directory"
    )
    select_parser.add_argument(
        "--step", required=True, metavar="<name>", help="layout step name"
    )
    select_parser.add_argument(
        "--layout",
        default=None,
        metavar="<path>",
        help="signed layout metadata used for signature/authorization checks",
    )
    select_parser.add_argument(
        "--allowed-usage",
        nargs="+",
        default=None,
        metavar="<usage>",
        help="usage labels allowed for selection (default: formal)",
    )
    select_parser.add_argument(
        "--allow-untagged",
        action="store_true",
        help="also select legacy candidates that lack a usage field",
    )
    select_parser.add_argument(
        "--no-signature-check",
        action="store_true",
        help="skip signature/authorization checks (usage-only selection)",
    )
    select_parser.add_argument(
        "--stage",
        default=None,
        metavar="<dir>",
        help="stage selected links as canonical '<step>.<keyid>.link' files",
    )
    select_parser.add_argument(
        "--output",
        default=None,
        metavar="<path>",
        help="write the decision JSON to this file in addition to stdout",
    )

    inspect_parser = subparsers.add_parser(
        "inspect", help="print the extracted usage/identity of one link file"
    )
    inspect_parser.add_argument(
        "--file", required=True, metavar="<path>", help="link metadata file"
    )

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI entry point for candidate inspection and policy selection."""
    parser = create_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            info = inspect_candidate(args.file)
            print(json.dumps(info.to_dict(), indent=2, sort_keys=True))
            return 0

        policy = UsagePolicy.create(
            allowed_usages=args.allowed_usage,
            allow_untagged=args.allow_untagged,
            verify_signatures=not args.no_signature_check,
        )
        decision = select_for_step(
            args.archive,
            args.step,
            policy=policy,
            layout=args.layout,
        )

        staged: list[str] = []
        if args.stage:
            staged = stage_selected(decision, args.stage)

        output = decision.to_dict()
        output["staged"] = staged
        rendered = json.dumps(output, indent=2, sort_keys=True)

        if args.output:
            output_path = Path(args.output)
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text(rendered + "\n", encoding="utf-8")

        print(rendered)
        return 0

    except Exception as exc:  # noqa: BLE001
        LOG.error("(in-toto-usage-policy) %s: %s", type(exc).__name__, exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
