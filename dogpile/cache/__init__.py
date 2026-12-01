from .backends import register_backend
from .region import CacheRegion
from .region import make_region
from .api import ABSENT
from .api import CachedAbsence
from .. import __version__

# backwards compat

__all__ = [
    "CacheRegion",
    "make_region",
    "register_backend",
    "ABSENT",
    "CachedAbsence",
    "__version__",
]
