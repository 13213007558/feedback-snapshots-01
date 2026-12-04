"""Local test plugin entry (initial pointer). Returns only a local marker."""

MARKER = "local-marker-alpha-v1"


def activate():
    """Entry-point callable: the test module returns its local marker only."""
    return MARKER
