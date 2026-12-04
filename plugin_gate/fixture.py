"""Build the temporary distribution used by the acceptance scenario.

The fixture simulates one release distribution ``demo-plugins`` that registers
two entry points in group ``demo.plugins``:

* ``alpha`` -> the alpha test module (pointer updated once later);
* ``beta``  -> the beta test module (never touched).

The generated plugin modules are inert: each only defines a local marker and
a zero-argument ``activate()`` that returns that marker. No network, no
filesystem side effects beyond returning the marker.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from pathlib import Path

from .model import DEFAULT_GROUP

DIST_NAME = "demo-plugins"
DIST_VERSION = "1.0.0"
DIST_INFO_DIR = f"{DIST_NAME.replace('-', '_')}-{DIST_VERSION}.dist-info"

ALPHA_NAME = "alpha"
BETA_NAME = "beta"

ALPHA_V1_MARKER = "local-marker-alpha-v1"
ALPHA_V2_MARKER = "local-marker-alpha-v2"
BETA_MARKER = "local-marker-beta-v1"

ALPHA_INITIAL_TARGET = "alpha:activate"
ALPHA_UPDATED_TARGET = "alpha_v2:activate"
BETA_TARGET = "beta:activate"

_ALPHA_V1_SOURCE = '''"""Local test plugin entry (initial pointer). Returns only a local marker."""

MARKER = "{marker}"


def activate():
    """Entry-point callable: the test module returns its local marker only."""
    return MARKER
'''

_ALPHA_V2_SOURCE = '''"""Local test plugin entry (updated pointer). Returns only a local marker."""

MARKER = "{marker}"


def activate():
    """Entry-point callable for the repointed alpha target."""
    return MARKER
'''

_BETA_SOURCE = '''"""Local test plugin entry (unchanged pointer). Returns only a local marker."""

MARKER = "{marker}"


def activate():
    """Entry-point callable: the test module returns its local marker only."""
    return MARKER
'''

_METADATA_TEMPLATE = """Metadata-Version: 2.1
Name: {dist_name}
Version: {version}
Summary: Temporary distribution for the plugin-gate acceptance demo
"""


@dataclass(frozen=True)
class Fixture:
    root: Path
    site: Path
    package: str
    dist_info: Path

    def entry_points_text(self, *, alpha_target_suffix: str = ALPHA_INITIAL_TARGET) -> str:
        return render_entry_points(self.package, alpha_target_suffix)


def render_entry_points(package: str, alpha_suffix: str) -> str:
    return (
        f"[{DEFAULT_GROUP}]\n"
        f"{ALPHA_NAME} = {package}.{alpha_suffix}\n"
        f"{BETA_NAME} = {package}.{BETA_TARGET}\n"
    )


def build_initial_distribution(
    site: str | Path,
    *,
    package: str = "demoplugins",
) -> Fixture:
    """Create the v1 temporary distribution with two initial entry points."""

    site_path = Path(site)
    package_dir = site_path / package
    package_dir.mkdir(parents=True, exist_ok=True)
    (package_dir / "__init__.py").write_text(
        '"""Temporary local plugin package for gate verification."""\n',
        encoding="utf-8",
    )
    (package_dir / "alpha.py").write_text(
        _ALPHA_V1_SOURCE.format(marker=ALPHA_V1_MARKER), encoding="utf-8"
    )
    (package_dir / "beta.py").write_text(
        _BETA_SOURCE.format(marker=BETA_MARKER), encoding="utf-8"
    )

    dist_info = site_path / DIST_INFO_DIR
    dist_info.mkdir(parents=True, exist_ok=True)
    (dist_info / "METADATA").write_text(
        _METADATA_TEMPLATE.format(dist_name=DIST_NAME, version=DIST_VERSION),
        encoding="utf-8",
    )
    (dist_info / "entry_points.txt").write_text(
        render_entry_points(package, ALPHA_INITIAL_TARGET), encoding="utf-8"
    )
    (dist_info / "top_level.txt").write_text(package + "\n", encoding="utf-8")
    (dist_info / "RECORD").write_text(
        "demo_plugins-{version}.dist-info/METADATA,,\n".format(version=DIST_VERSION),
        encoding="utf-8",
    )
    return Fixture(root=site_path.parent, site=site_path, package=package, dist_info=dist_info)


def apply_alpha_pointer_update(fixture: Fixture) -> dict[str, str]:
    """Repoint only the alpha entry to the new module; keep every name stable.

    Returns the before/after ``entry_points.txt`` text and a unified diff so
    the single-item change is directly auditable. Beta's line is untouched.
    """

    ep_path = fixture.dist_info / "entry_points.txt"
    old_text = ep_path.read_text(encoding="utf-8")

    v2_module = fixture.site / fixture.package / "alpha_v2.py"
    v2_module.write_text(
        _ALPHA_V2_SOURCE.format(marker=ALPHA_V2_MARKER), encoding="utf-8"
    )

    new_text = render_entry_points(fixture.package, ALPHA_UPDATED_TARGET)
    ep_path.write_text(new_text, encoding="utf-8")

    diff = "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile="entry_points.txt (plan v1 release)",
            tofile="entry_points.txt (updated release)",
        )
    )
    return {
        "file": str(ep_path),
        "old_text": old_text,
        "new_text": new_text,
        "diff": diff,
        "changed_entry": ALPHA_NAME,
        "old_target": f"{fixture.package}.{ALPHA_INITIAL_TARGET}",
        "new_target": f"{fixture.package}.{ALPHA_UPDATED_TARGET}",
        "new_module_file": str(v2_module),
    }
