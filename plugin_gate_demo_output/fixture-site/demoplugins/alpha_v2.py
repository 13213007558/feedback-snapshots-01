"""Local test plugin entry (updated pointer). Returns only a local marker."""

MARKER = "local-marker-alpha-v2"


def activate():
    """Entry-point callable for the repointed alpha target."""
    return MARKER
