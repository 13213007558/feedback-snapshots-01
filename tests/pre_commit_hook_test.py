import io
import json
import subprocess
import sys
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import List
from unittest import mock

import pytest

from detect_secrets.core import baseline
from detect_secrets.core.secrets_collection import SecretsCollection
from detect_secrets.pre_commit_hook import main
from detect_secrets.settings import transient_settings
from testing.mocks import disable_gibberish_filter
from testing.mocks import mock_named_temporary_file


@pytest.fixture(autouse=True)
def configure_settings():
    with transient_settings({
        'plugins_used': [{'name': 'Base64HighEntropyString', 'limit': 4.5}],
    }):
        yield


def test_file_with_secrets():
    assert_commit_blocked(['test_data/files/file_with_secrets.py'])


def test_file_with_no_secrets():
    assert_commit_succeeds(['test_data/files/file_with_no_secrets.py'])


def test_quit_early_if_bad_baseline():
    with pytest.raises(SystemExit):
        main(['test_data/files/file_with_secrets.py', '--baseline', 'does-not-exist'])


def test_quit_if_baseline_is_changed_but_not_staged():
    with mock.patch(
        'detect_secrets.pre_commit_hook.raise_exception_if_baseline_file_is_unstaged',
    ) as m:
        m.side_effect = ValueError
        assert_commit_blocked([
            'test_data/files/file_with_no_secrets.py',
            '--baseline',
            '.secrets.baseline',
        ])


def test_baseline_filters_out_known_secrets():
    secrets = SecretsCollection()
    secrets.scan_file('test_data/each_secret.py')

    assert secrets

    with disable_gibberish_filter():
        with mock_named_temporary_file() as f:
            baseline.save_to_file(secrets, f.name)
            f.seek(0)

            # This succeeds, because all the secrets are known.
            assert_commit_succeeds([
                'test_data/each_secret.py',
                '--baseline',
                f.name,
            ])

        # Remove one arbitrary secret, so that it won't be the full set.
        secrets.data[str(Path('test_data/each_secret.py'))].pop()

        with mock_named_temporary_file() as f:
            baseline.save_to_file(secrets, f.name)
            f.seek(0)

            # Test that it isn't the case that a baseline is provided, and everything passes.
            assert_commit_blocked([
                'test_data/each_secret.py',
                '--baseline',
                f.name,
            ])


def test_console_output():
    command = ['test_data/files/file_with_secrets.py']

    # Redirect stdout
    capturedOutput = io.StringIO()
    sys.stdout = capturedOutput

    main(command)

    # Reset redirect stdout
    sys.stdout = sys.__stdout__

    # Assert formatting
    output = capturedOutput.getvalue()
    assert output.startswith('ERROR: Potential secrets about to be committed to git repo!')
    assert 'Total secrets detected: 1' in output


def test_console_output_json_formatting():
    command = ['--json', 'test_data/files/file_with_secrets.py']

    # Redirect stdout
    capturedOutput = io.StringIO()
    sys.stdout = capturedOutput

    main(command)

    # Reset redirect stdout
    sys.stdout = sys.__stdout__

    # Assert formatting
    data = json.loads(capturedOutput.getvalue())
    assert (data['version'])
    assert (data['plugins_used'])
    assert (data['filters_used'])
    assert (data['results'])
    assert (data['generated_at'])


class TestModifiesBaselineFromVersionChange:
    FILENAME = 'test_data/files/file_with_secrets.py'

    def test_success(self):
        with self.get_baseline_file() as f:
            assert_commit_blocked_with_diff_exit_code([
                # We use file_with_no_secrets so that we can be certain that the commit is blocked
                # due to the version change only.
                'test_data/files/file_with_no_secrets.py',
                '--baseline',
                f.name,
            ])

    def test_maintains_labelled_data(self):
        def label_secret(secrets):
            list(secrets[str(Path(self.FILENAME))])[0].is_secret = True
            return baseline.format_for_output(secrets)

        with self.get_baseline_file(formatter=label_secret) as f:
            assert_commit_blocked_with_diff_exit_code([
                'test_data/files/file_with_no_secrets.py',
                '--baseline',
                f.name,
            ])

            f.seek(0)
            data = json.loads(f.read())

            assert data['results'][str(Path(self.FILENAME))][0]['is_secret']

    def test_maintains_slim_mode(self):
        with self.get_baseline_file(
            formatter=partial(baseline.format_for_output, is_slim_mode=True),
        ) as f:
            assert_commit_blocked_with_diff_exit_code([
                'test_data/files/file_with_no_secrets.py',
                '--baseline',
                f.name,
            ])

            f.seek(0)
            assert b'line_number' not in f.read()

    @contextmanager
    def get_baseline_file(self, formatter=baseline.format_for_output):
        secrets = SecretsCollection()
        secrets.scan_file(self.FILENAME)

        with mock_named_temporary_file() as f:
            with mock.patch('detect_secrets.core.baseline.VERSION', '0.0.1'):
                data = formatter(secrets)

            # Simulating old version
            data['plugins_used'][0]['base64_limit'] = data['plugins_used'][0].pop('limit')
            baseline.save_to_file(data, f.name)

            yield f


class TestLineNumberChanges:
    FILENAME = 'test_data/files/file_with_secrets.py'

    def test_modifies_baseline(self, modified_baseline):
        with mock_named_temporary_file() as f:
            baseline.save_to_file(modified_baseline, f.name)

            assert_commit_blocked_with_diff_exit_code([
                self.FILENAME,
                '--baseline',
                f.name,
            ])

    def test_does_not_modify_slim_baseline(self, modified_baseline):
        with mock_named_temporary_file() as f:
            baseline.save_to_file(
                baseline.format_for_output(modified_baseline, is_slim_mode=True),
                f.name,
            )

            assert_commit_succeeds([
                self.FILENAME,
                '--baseline',
                f.name,
            ])

    @pytest.fixture
    def modified_baseline(self):
        secrets = SecretsCollection()
        secrets.scan_file(self.FILENAME)
        for _, secret in secrets:
            secret.line_number += 1

        yield secrets


def assert_commit_succeeds(command: List[str]):
    assert main(command) == 0


def assert_commit_blocked(command: List[str]):
    assert main(command) == 1


def assert_commit_blocked_with_diff_exit_code(command: List[str]):
    assert main(command) == 3


class TestTimeBoundedApprovals:
    """End-to-end checks for approval, copy, and expiry semantics."""

    KEY = b'test-approval-signing-key'
    SECRET_LINE = 'token = "c2VjcmV0LWJhc2U2NC1zdHJpbmctZm9yLXRlc3Q="\n'

    @pytest.fixture
    def project(self, tmp_path, monkeypatch):
        project = tmp_path / 'project'
        project.mkdir()
        subprocess.call(['git', 'init', '-q', str(project)])
        subprocess.call(['git', '-C', str(project), 'config', 'user.email', 'test@example.com'])
        subprocess.call(['git', '-C', str(project), 'config', 'user.name', 'Test'])
        monkeypatch.chdir(project)
        monkeypatch.setenv('DETECT_SECRETS_APPROVAL_KEY', self.KEY.decode())
        monkeypatch.setenv('DETECT_SECRETS_NOW', '2026-11-28T12:00:00Z')
        return project

    def _write_secret(self, name: str, approval_id: str = '') -> None:
        suffix = (
            f'  # detect-secrets: approval {approval_id}'
            if approval_id
            else ''
        )
        with open(name, 'w') as f:
            f.write(self.SECRET_LINE.rstrip('\n') + suffix + '\n')

    def _baseline(self, filename: str) -> None:
        from detect_secrets.core import baseline
        from detect_secrets.settings import transient_settings

        with transient_settings({
            'plugins_used': [{'name': 'Base64HighEntropyString', 'limit': 3.0}],
            'filters_used': [],
        }):
            secrets = baseline.create(filename)
            baseline.save_to_file(secrets, '.secrets.baseline')

    def _approve(self, expires: str = '2026-11-30') -> str:
        from detect_secrets.approval_cli import create_approval
        from detect_secrets.core import approval as approvals

        result = create_approval(
            '.secrets.baseline',
            finding=1,
            approval_id=None,
            expires_at=approvals.parse_expiry(expires),
            approved_by='security@example.com',
            reason='temporary demo',
            key_file=None,
        )
        return result['approval_id']

    def test_original_passes_copy_blocks_and_expiry_reopens_the_case(self, project):
        self._write_secret('config_a.py')
        self._baseline('config_a.py')
        subprocess.check_call(['git', 'add', '.secrets.baseline'])

        approval_id = self._approve()
        self._write_secret('config_a.py', approval_id)
        self._write_secret('config_b.py', approval_id)
        subprocess.check_call(['git', 'add', '.secrets.baseline'])

        assert main(['config_a.py', '--baseline', '.secrets.baseline']) == 0
        assert main(['config_b.py', '--baseline', '.secrets.baseline']) == 1

        # Reloading the baseline and rescanning uses the current clock.
        from detect_secrets.core import baseline
        reloaded = baseline.load(
            baseline.load_from_file('.secrets.baseline'),
            filename='.secrets.baseline',
        )
        assert reloaded.approvals[0].id == approval_id
        summary = baseline.decision_summary(reloaded)
        statuses = {
            item['filename']: item['status']
            for item in summary['decisions']
        }
        assert statuses['config_a.py'] == 'approved'

        # Advance the clock past the end-of-month expiry.
        import os
        os.environ['DETECT_SECRETS_NOW'] = '2026-12-01T00:00:01Z'
        assert main(['config_a.py', '--baseline', '.secrets.baseline']) == 1
        assert main(['config_b.py', '--baseline', '.secrets.baseline']) == 1

        summary = baseline.decision_summary(reloaded)
        expired = [
            item for item in summary['decisions']
            if item['filename'] == 'config_a.py'
        ][0]
        assert expired['status'] == 'expired'
        assert expired['reason'] == 'approval_expired'
        assert summary['review']

    def test_inline_allowlist_is_not_an_approval(self, project):
        with open('config.py', 'w') as f:
            f.write('# pragma: allowlist nextline secret\n')
            f.write(self.SECRET_LINE)

        self._baseline('config.py')
        subprocess.check_call(['git', 'add', '.secrets.baseline'])

        # A plain pragma suppresses scanning but must not appear as an approval.
        assert main(['config.py', '--baseline', '.secrets.baseline']) == 0

        from detect_secrets.core import baseline
        summary = baseline.decision_summary(
            baseline.load(
                baseline.load_from_file('.secrets.baseline'),
                filename='.secrets.baseline',
            ),
        )
        assert summary['counts']['approved'] == 0

    def test_tampered_approval_requires_review(self, project):
        self._write_secret('config_a.py')
        self._baseline('config_a.py')
        subprocess.check_call(['git', 'add', '.secrets.baseline'])
        approval_id = self._approve()

        from detect_secrets.core import baseline
        data = baseline.load_from_file('.secrets.baseline')
        data['approvals'][0]['approved_by'] = 'attacker'
        baseline.save_to_file(data, '.secrets.baseline')
        subprocess.check_call(['git', 'add', '.secrets.baseline'])

        self._write_secret('config_a.py', approval_id)
        assert main(['config_a.py', '--baseline', '.secrets.baseline']) == 1

    def test_moving_within_the_same_file_keeps_the_approval(self, project):
        self._write_secret('config_a.py')
        self._baseline('config_a.py')
        subprocess.check_call(['git', 'add', '.secrets.baseline'])

        approval_id = self._approve()
        subprocess.check_call(['git', 'add', '.secrets.baseline'])
        with open('config_a.py', 'w') as f:
            f.write('# leading comment\n')
            f.write(self.SECRET_LINE.rstrip('\n'))
            f.write(f'  # detect-secrets: approval {approval_id}\n')

        # A line-number update is a baseline modification, not a new finding.
        assert main(['config_a.py', '--baseline', '.secrets.baseline']) == 3
        subprocess.check_call(['git', 'add', '.secrets.baseline'])
        assert main(['config_a.py', '--baseline', '.secrets.baseline']) == 0

        from detect_secrets.core import baseline
        reloaded = baseline.load(
            baseline.load_from_file('.secrets.baseline'),
            filename='.secrets.baseline',
        )
        assert [item.id for item in reloaded.approvals] == [approval_id]
        summary = baseline.decision_summary(reloaded)
        assert summary['counts']['approved'] == 1
