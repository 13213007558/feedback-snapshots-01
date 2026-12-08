"""Pytest fixtures and path bootstrap.

The project lives under the psycopg repository whose top-level ``psycopg/``
source directory is an *uncompiled* editable install: importing psycopg from
the repository root picks up that namespace package instead of the working
binary build. Tests therefore run from this package directory and rely on the
installed psycopg in the virtual environment.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
