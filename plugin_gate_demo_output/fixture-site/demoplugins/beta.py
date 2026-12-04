"""Local test plugin entry (unchanged pointer). Returns only a local marker."""

MARKER = "local-marker-beta-v1"


def activate():
    """Entry-point callable: the test module returns its local marker only."""
    return MARKER
