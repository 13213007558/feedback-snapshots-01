"""
Reading a baseline report (e.g. one received from a partner, to compare against
local findings) and executing a scan are two different permission domains:

    1. Comparison only *reads* the report. It needs to identify the original
       plugin types, but it must never initialize the implementations that the
       foreign configuration specifies, nor leak foreign selections into the
       local execution configuration.

    2. Normal scans and the pre-commit hook run with the locally approved
       configuration (e.g. the repository's own baseline).

These tests interleave the two flows, and verify that the boundary holds --
including after a malformed report fails to load.
"""
import re
from typing import Any
from typing import Dict
from typing import List
from typing import Set
from typing import Tuple

import pytest

from detect_secrets import pre_commit_hook
from detect_secrets.__version__ import VERSION
from detect_secrets.audit.compare import _get_baseline_from_file
from detect_secrets.core import baseline
from detect_secrets.core.plugins.util import get_mapping_from_secret_type_to_class
from detect_secrets.core.potential_secret import PotentialSecret
from detect_secrets.plugins.base import RegexBasedDetector
from detect_secrets.settings import get_settings
from testing.mocks import disable_gibberish_filter
from testing.mocks import mock_named_temporary_file


# Records of everything the local plugins actually did.
INITIALIZATION_LOG: List[str] = []
ANALYSIS_LOG: List[Tuple[str, str, int]] = []


class CallRecordingPlugin(RegexBasedDetector):
    """A local plugin that only records how it was invoked."""

    def __init__(self, limit: float = 0) -> None:
        INITIALIZATION_LOG.append(self.__class__.__name__)
        self.limit = limit
        super().__init__()

    def analyze_line(
        self,
        filename: str,
        line: str,
        line_number: int = 0,
        **kwargs: Any,
    ) -> Set[PotentialSecret]:
        ANALYSIS_LOG.append((self.secret_type, filename, line_number))
        return super().analyze_line(filename, line, line_number=line_number, **kwargs)


class LocalAlphaPlugin(CallRecordingPlugin):
    secret_type = 'Local Alpha'
    denylist = (re.compile(r'alpha-\d{4}'),)


class LocalBetaPlugin(CallRecordingPlugin):
    secret_type = 'Local Beta'
    denylist = (re.compile(r'beta-\d{4}'),)


# The locally approved execution configuration.
LOCAL_PLUGINS_USED = [
    {'name': 'LocalAlphaPlugin', 'limit': 1.5},
    {'name': 'LocalBetaPlugin', 'limit': 2.5},
]
LOCAL_PLUGIN_SETTINGS = {
    'LocalAlphaPlugin': {'limit': 1.5},
    'LocalBetaPlugin': {'limit': 2.5},
}

# The partner's baselines specify their own (foreign) configuration for the same
# plugin names. These selections must never be initialized or retained locally.
PARTNER_PLUGINS_USED = [
    {'name': 'LocalAlphaPlugin', 'limit': 9.9},
    {'name': 'LocalBetaPlugin', 'limit': 9.9},
]


@pytest.fixture(autouse=True)
def register_local_plugins():
    mapping = get_mapping_from_secret_type_to_class()
    mapping[LocalAlphaPlugin.secret_type] = LocalAlphaPlugin
    mapping[LocalBetaPlugin.secret_type] = LocalBetaPlugin

    INITIALIZATION_LOG.clear()
    ANALYSIS_LOG.clear()
    try:
        yield
    finally:
        # On next run, it should re-initialize to base state.
        get_mapping_from_secret_type_to_class.cache_clear()


def make_baseline(plugins_used: List[Dict[str, Any]], results: Dict[str, Any]) -> Dict[str, Any]:
    return {
        'version': VERSION,
        'plugins_used': plugins_used,
        'filters_used': [],
        'results': results,
    }


def make_secret_entry(secret_type: str, secret: str, line_number: int) -> Dict[str, Any]:
    return {
        'type': secret_type,
        'hashed_secret': PotentialSecret.hash_secret(secret),
        'line_number': line_number,
        'is_verified': False,
    }


def save_baseline(payload: Dict[str, Any], filename: str) -> None:
    baseline.save_to_file(payload, filename)


def test_interleaved_comparison_and_hook_scan(capsys):
    # The machine starts off with its locally approved configuration.
    get_settings().configure_plugins(LOCAL_PLUGINS_USED)

    partner_baseline_a = make_baseline(
        plugins_used=PARTNER_PLUGINS_USED,
        results={
            'partner/alpha.py': [make_secret_entry('Local Alpha', 'alpha-1000', 3)],
        },
    )
    partner_baseline_b = make_baseline(
        plugins_used=PARTNER_PLUGINS_USED,
        results={
            'partner/alpha.py': [make_secret_entry('Local Alpha', 'alpha-3000', 7)],
            'partner/beta.py': [make_secret_entry('Local Beta', 'beta-2000', 5)],
        },
    )
    local_baseline = make_baseline(plugins_used=LOCAL_PLUGINS_USED, results={})

    with mock_named_temporary_file() as partner_a, \
            mock_named_temporary_file() as partner_b, \
            mock_named_temporary_file() as approved, \
            mock_named_temporary_file(suffix='.py') as target:
        save_baseline(partner_baseline_a, partner_a.name)
        save_baseline(partner_baseline_b, partner_b.name)
        save_baseline(local_baseline, approved.name)

        target.write(b'token = "alpha-4242"\n')
        target.seek(0)

        # Phase 1: obtain comparison information from the partner's first report.
        collection_a, config_a = _get_baseline_from_file(partner_a.name)

        # The report is read: original plugin types are identified...
        assert config_a['plugins_used'] == PARTNER_PLUGINS_USED
        assert collection_a.files == {'partner/alpha.py'}
        assert {secret.type for _, secret in collection_a} == {'Local Alpha'}

        # ...but nothing was initialized, nothing was scanned, and the foreign
        # selections did not touch the local execution configuration.
        assert not INITIALIZATION_LOG
        assert not ANALYSIS_LOG
        assert get_settings().plugins == LOCAL_PLUGIN_SETTINGS

        # Phase 2: the pre-commit hook scans with the locally approved baseline.
        with disable_gibberish_filter():
            assert pre_commit_hook.main([target.name, '--baseline', approved.name]) == 1

        # Both local plugins were initialized exactly once, and actually scanned
        # the file -- finding the secret that only the alpha plugin detects.
        assert INITIALIZATION_LOG == ['LocalAlphaPlugin', 'LocalBetaPlugin']
        assert sorted(ANALYSIS_LOG) == sorted([
            ('Local Alpha', target.name, 1),
            ('Local Beta', target.name, 1),
        ])
        assert 'Total secrets detected: 1' in capsys.readouterr().out

        # Phase 3: obtain comparison information from the partner's second report.
        collection_b, config_b = _get_baseline_from_file(partner_b.name)

        assert config_b['plugins_used'] == PARTNER_PLUGINS_USED
        assert {secret.type for _, secret in collection_b} == {'Local Alpha', 'Local Beta'}

        # The interleaved comparison did not initialize or scan anything else,
        # and the hook's execution configuration is still the local one.
        assert INITIALIZATION_LOG == ['LocalAlphaPlugin', 'LocalBetaPlugin']
        assert len(ANALYSIS_LOG) == 2
        assert get_settings().plugins == LOCAL_PLUGIN_SETTINGS

        # Phase 4: the partner sends a malformed report.
        save_baseline(
            {
                'version': VERSION,
                'plugins_used': PARTNER_PLUGINS_USED,
                # Missing `results` -- this cannot be read as a baseline.
            },
            partner_a.name,
        )
        with pytest.raises(KeyError):
            _get_baseline_from_file(partner_a.name)

        # The failed read leaves no foreign selections behind: the local
        # configuration is exactly what it was, and nothing else was initialized.
        assert get_settings().plugins == LOCAL_PLUGIN_SETTINGS
        assert INITIALIZATION_LOG == ['LocalAlphaPlugin', 'LocalBetaPlugin']
        assert len(ANALYSIS_LOG) == 2
