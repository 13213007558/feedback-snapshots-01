#!/usr/bin/env python3
"""Run the T21 probe suite with the project addopts neutralized.

The repository pyproject sets ``timeout = 300`` for pytest-timeout, which is
not part of .feedback/requirements.txt; under ``--strict-config`` that unknown
option aborts a plain pytest run in the minimal review venv. This runner keeps
the same tests and assertions but replaces addopts.
"""
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
raise SystemExit(pytest.main([
    str(HERE / 'test_session_scoping.py'),
    '-p', 'no:cacheprovider', '-o', 'addopts=', '-v', '--tb=short',
    *sys.argv[1:],
]))
