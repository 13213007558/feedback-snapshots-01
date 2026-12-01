"""End-to-end tests for replay retention policies."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from cookiecutter.cli import main as cli_main
from cookiecutter.exceptions import ReplayValuesMissingException
from cookiecutter.main import cookiecutter

TEMPLATE = 'tests/fake-repo-replay-retain'


@pytest.fixture
def replay_dir(tmp_path) -> Path:
    """Return an isolated replay directory for a test."""
    directory = tmp_path / 'replay'
    directory.mkdir()
    return directory


@pytest.fixture
def output_dir(tmp_path) -> Path:
    """Return an isolated output directory for a test."""
    directory = tmp_path / 'output'
    directory.mkdir()
    return directory


def config_for(replay_dir: Path) -> dict:
    """Build a default_config dict pointing replay at a temp directory."""
    return {'replay_dir': str(replay_dir)}


def read_replay(replay_dir: Path, name: str = 'fake-repo-replay-retain') -> dict:
    """Read the replay JSON written for a fixture template."""
    with (replay_dir / f'{name}.json').open(encoding='utf-8') as infile:
        return json.load(infile)


def test_first_generation_keeps_allowed_fields(mocker, replay_dir, output_dir) -> None:
    """A fresh run writes only allowed fields and still renders the project."""
    mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        side_effect=lambda _var, default, _prompts, _prefix: default,
    )

    project_dir = cookiecutter(
        TEMPLATE,
        no_input=False,
        output_dir=str(output_dir),
        replay_exclude_fields=['api_token'],
        default_config=config_for(replay_dir),
    )

    readme = Path(project_dir, 'README.md').read_text()
    assert 'repo=retained-project' in readme
    assert 'token=default-token' in readme
    assert 'url=https://retained-project.example.com' in readme

    dumped = read_replay(replay_dir)
    assert 'api_token' not in dumped['cookiecutter']
    assert 'api_token' not in dumped['_cookiecutter']
    assert dumped['cookiecutter']['project_name'] == 'Retained Project'


def test_replay_reuses_public_fields_and_filters_old_secret(
    mocker, replay_dir, output_dir
) -> None:
    """Retained values are reused while a secret from an old file is reacquired."""
    replay_file = replay_dir / 'fake-repo-replay-retain.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Legacy Project',
                    'api_token': 'legacy-secret',
                    'repo_name': 'legacy-project',
                    'service_url': 'https://legacy-project.example.com',
                    'description': 'legacy',
                },
                '_cookiecutter': {
                    'project_name': 'Legacy Project',
                    'api_token': 'legacy-secret',
                },
            }
        ),
        encoding='utf-8',
    )
    prompt = mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        return_value='fresh-token',
    )

    project_dir = cookiecutter(
        TEMPLATE,
        replay=True,
        output_dir=str(output_dir),
        replay_exclude_fields=['api_token'],
        default_config=config_for(replay_dir),
    )

    assert prompt.call_count == 1
    assert prompt.call_args[0][0] == 'api_token'
    readme = Path(project_dir, 'README.md').read_text()
    assert 'repo=legacy-project' in readme
    assert 'token=fresh-token' in readme

    dumped = read_replay(replay_dir)
    assert 'api_token' not in dumped['cookiecutter']
    assert 'fresh-token' in dumped['cookiecutter']['description']
    assert 'api_token' not in dumped['_cookiecutter']


def test_explicit_override_wins_and_updates_replay(
    mocker, replay_dir, output_dir
) -> None:
    """extra_context can supply a filtered value without prompting."""
    prompt = mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        side_effect=lambda _var, default, _prompts, _prefix: default,
    )

    project_dir = cookiecutter(
        TEMPLATE,
        no_input=False,
        extra_context={'api_token': 'from-flag'},
        output_dir=str(output_dir),
        replay_exclude_fields=['api_token'],
        default_config=config_for(replay_dir),
    )

    assert prompt.called
    readme = Path(project_dir, 'README.md').read_text()
    assert 'token=from-flag' in readme
    dumped = read_replay(replay_dir)
    assert 'api_token' not in dumped['cookiecutter']


def test_dependent_public_default_is_rerendered(mocker, replay_dir, output_dir) -> None:
    """A public default that references a filtered value is re-rendered."""
    replay_file = replay_dir / 'fake-repo-replay-dependents.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Dependent Project',
                    'token': 'old-token',
                    'repo_name': 'dependent-project',
                    'registry_host': 'old-token.registry.example.com',
                    'package_name': 'dependent_project',
                }
            }
        ),
        encoding='utf-8',
    )
    mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        return_value='new-token',
    )

    project_dir = cookiecutter(
        'tests/fake-repo-replay-dependents',
        replay=True,
        output_dir=str(output_dir),
        replay_exclude_fields=['token'],
        default_config=config_for(replay_dir),
    )

    values = Path(project_dir, 'values.txt').read_text()
    assert 'host=new-token.registry.example.com' in values
    assert 'package=dependent_project' in values
    assert 'token=new-token' in values

    dumped = read_replay(replay_dir, 'fake-repo-replay-dependents')
    assert dumped['cookiecutter']['registry_host'] == ('new-token.registry.example.com')
    assert 'token' not in dumped['cookiecutter']


def test_non_interactive_replay_reports_missing_filtered_value(
    mocker, replay_dir, output_dir
) -> None:
    """Non-interactive replay reports instead of using the template default."""
    replay_file = replay_dir / 'fake-repo-replay-retain.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Retained Project',
                    'api_token': 'old-secret',
                    'repo_name': 'retained-project',
                    'service_url': 'https://retained-project.example.com',
                    'description': 'old',
                }
            }
        ),
        encoding='utf-8',
    )
    prompt = mocker.patch('cookiecutter.prompt.read_user_variable')

    with pytest.raises(ReplayValuesMissingException) as exc_info:
        cookiecutter(
            TEMPLATE,
            replay=True,
            no_input=True,
            output_dir=str(output_dir),
            replay_exclude_fields=['api_token'],
            default_config=config_for(replay_dir),
        )

    assert exc_info.value.missing_fields == ['api_token']
    assert not prompt.called
    assert not (output_dir / 'retained-project').exists()


def test_retained_field_is_reused_without_prompting(
    mocker, replay_dir, output_dir
) -> None:
    """A retained field may still feed later public default expressions."""
    replay_file = replay_dir / 'fake-repo-replay-retain.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Reused Project',
                    'repo_name': 'reused-project',
                    'service_url': 'https://reused-project.example.com',
                    'description': 'kept',
                }
            }
        ),
        encoding='utf-8',
    )
    prompt = mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        return_value='token-from-prompt',
    )

    project_dir = cookiecutter(
        TEMPLATE,
        replay=True,
        output_dir=str(output_dir),
        replay_exclude_fields=['api_token'],
        default_config=config_for(replay_dir),
    )

    assert prompt.call_count == 1
    readme = Path(project_dir, 'README.md').read_text()
    assert 'repo=reused-project' in readme
    assert 'token=token-from-prompt' in readme


def test_second_template_keeps_its_own_policy(mocker, replay_dir, output_dir) -> None:
    """A second template with the same policy keeps allowed values."""
    mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        side_effect=lambda _var, default, _prompts, _prefix: default,
    )

    cookiecutter(
        'tests/fake-repo-replay-dependents',
        no_input=False,
        output_dir=str(output_dir),
        replay_exclude_fields=['token'],
        default_config=config_for(replay_dir),
    )

    dumped = read_replay(replay_dir, 'fake-repo-replay-dependents')
    assert 'token' not in dumped['cookiecutter']
    assert dumped['cookiecutter']['registry_host'] == (
        'default-token.registry.example.com'
    )
    assert dumped['cookiecutter']['package_name'] == 'dependent_project'


def test_custom_replay_file_honours_policy(
    mocker, tmp_path, replay_dir, output_dir
) -> None:
    """--replay-file style paths apply the same retention policy."""
    replay_file = tmp_path / 'custom-store.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Custom Store',
                    'api_token': 'old-secret',
                    'repo_name': 'custom-store',
                    'service_url': 'https://custom-store.example.com',
                    'description': 'old',
                }
            }
        ),
        encoding='utf-8',
    )
    mocker.patch(
        'cookiecutter.prompt.read_user_variable',
        return_value='fresh-token',
    )

    project_dir = cookiecutter(
        TEMPLATE,
        replay=str(replay_file),
        output_dir=str(output_dir),
        replay_exclude_fields=['api_token'],
        default_config=config_for(replay_dir),
    )

    assert 'token=fresh-token' in Path(project_dir, 'README.md').read_text()
    # The custom file is a read-only source, so its secret is filtered on load
    # and the generated project must not receive it. The sanitized context is
    # written to the selected replay directory under the custom name.
    dumped = read_replay(replay_dir, 'custom-store')
    assert 'api_token' not in dumped['cookiecutter']
    assert 'fresh-token' in dumped['cookiecutter']['description']


def test_non_interactive_override_supplies_filtered_value(
    replay_dir, output_dir
) -> None:
    """extra_context can satisfy a filtered value without running interactively."""
    replay_file = replay_dir / 'fake-repo-replay-retain.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Retained Project',
                    'api_token': 'old-secret',
                    'repo_name': 'retained-project',
                    'service_url': 'https://retained-project.example.com',
                    'description': 'old',
                }
            }
        ),
        encoding='utf-8',
    )

    project_dir = cookiecutter(
        TEMPLATE,
        replay=True,
        no_input=True,
        extra_context={'api_token': 'from-config'},
        output_dir=str(output_dir),
        replay_exclude_fields=['api_token'],
        default_config=config_for(replay_dir),
    )

    readme = Path(project_dir, 'README.md').read_text()
    assert 'token=from-config' in readme
    dumped = read_replay(replay_dir)
    assert 'api_token' not in dumped['cookiecutter']
    assert 'from-config' in dumped['cookiecutter']['description']


def test_cli_no_input_reports_missing_value(replay_dir, tmp_path) -> None:
    """CLI surfaces the missing replay value instead of generating silently."""
    replay_file = replay_dir / 'fake-repo-replay-retain.json'
    replay_file.write_text(
        json.dumps(
            {
                'cookiecutter': {
                    'project_name': 'Retained Project',
                    'api_token': 'old-secret',
                    'repo_name': 'retained-project',
                    'service_url': 'https://retained-project.example.com',
                    'description': 'old',
                }
            }
        ),
        encoding='utf-8',
    )
    config_file = tmp_path / 'config.yaml'
    config_file.write_text(
        f'replay_dir: {replay_dir}\nreplay_exclude_fields:\n  - api_token\n',
        encoding='utf-8',
    )

    result = CliRunner().invoke(
        cli_main,
        [
            TEMPLATE,
            '--replay',
            '--no-input',
            '--config-file',
            str(config_file),
            '-o',
            str(tmp_path / 'out'),
        ],
    )

    assert result.exit_code == 1
    assert 'api_token' in result.output
