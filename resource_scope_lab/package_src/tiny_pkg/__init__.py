"""tiny_pkg: the smallest approved package used by the scope-lab record.

The package ships one data resource, ``asset.txt``.  It is imported either
from the ordinary source directory (development layout) or from the
``artifacts/tiny_pkg.zip`` copy (released layout).
"""

__version__ = "1.0.0"

RESOURCE_NAME = "asset.txt"
PACKAGE_NAME = "tiny_pkg"
