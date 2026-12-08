"""Vehicle GEO index cutover verification package (SS-261208-T17).

Runs against two independent Redis instances (``LAB_OLD_HOST`` /
``LAB_NEW_HOST``) inside the isolated Linux lab, with peer containers acting
as read/write load generators.  See ``README.md`` for the topology and the
acceptance gates.
"""

__version__ = "1.0.0"
