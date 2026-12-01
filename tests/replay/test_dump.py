"""test_dump."""

import json
import os

import pytest

from cookiecutter import replay


@pytest.fixture
def template_name() -> str:
    """Fixture to return a valid template_name."""
    return 'cookiedozer'


@pytest.fixture
def replay_file(replay_test_dir, template_name):
    """Fixture to return a actual file name of the dump."""
    file_name = f'{template_name}.json'
    return os.path.join(replay_test_dir, file_name)


@pytest.fixture(autouse=True)
def remove_replay_dump(request, replay_file) -> None:
    """Remove the replay file created by tests."""

    def fin_remove_replay_file() -> None:
        if os.path.exists(replay_file):
            os.remove(replay_file)

    request.addfinalizer(fin_remove_replay_file)


def test_value_error_if_key_missing_in_context(replay_test_dir, template_name) -> None:
    """Test that replay.dump raises if the context does not contain a key \
    named 'cookiecutter'."""
    with pytest.raises(ValueError):
        replay.dump(replay_test_dir, template_name, {'foo': 'bar'})


@pytest.fixture
def mock_ensure_failure(mocker):
    """Replace cookiecutter.replay.make_sure_path_exists function.

    Used to mock internal function and limit test scope.
    Always return expected value: False
    """
    return mocker.patch(
        'cookiecutter.replay.make_sure_path_exists', side_effect=OSError
    )


@pytest.fixture
def mock_ensure_success(mocker):
    """Replace cookiecutter.replay.make_sure_path_exists function.

    Used to mock internal function and limit test scope.
    Always return expected value: True
    """
    return mocker.patch('cookiecutter.replay.make_sure_path_exists', return_value=True)


def test_ioerror_if_replay_dir_creation_fails(
    mock_ensure_failure, replay_test_dir
) -> None:
    """Test that replay.dump raises when the replay_dir cannot be created."""
    with pytest.raises(OSError):
        replay.dump(replay_test_dir, 'foo', {'cookiecutter': {'hello': 'world'}})

    mock_ensure_failure.assert_called_once_with(replay_test_dir)


def test_run_json_dump(
    mocker,
    mock_ensure_success,
    mock_user_config,
    template_name,
    context,
    replay_test_dir,
    replay_file,
) -> None:
    """Test that replay.dump runs json.dump under the hood and that the context \
    is correctly written to the expected file in the replay_dir."""
    spy_get_replay_file = mocker.spy(replay, 'get_file_name')

    mock_json_dump = mocker.patch('json.dump', side_effect=json.dump)

    replay.dump(replay_test_dir, template_name, context)

    assert not mock_user_config.called
    mock_ensure_success.assert_called_once_with(replay_test_dir)
    spy_get_replay_file.assert_called_once_with(replay_test_dir, template_name)

    assert mock_json_dump.call_count == 1
    (dumped_context, outfile_handler), _kwargs = mock_json_dump.call_args
    assert outfile_handler.name == replay_file
    assert dumped_context == context


def test_dump_excludes_fields(replay_test_dir, template_name, context) -> None:
    """`replay.dump` must not write fields named in the denylist."""
    replay.dump(
        replay_test_dir,
        template_name,
        context,
        exclude_fields={'email'},
    )

    with open(
        replay.get_file_name(replay_test_dir, template_name), encoding='utf-8'
    ) as infile:
        dumped = json.load(infile)

    assert 'email' not in dumped['cookiecutter']
    assert dumped['cookiecutter']['full_name'] == 'Raphael Pierzina'


def test_dump_keep_fields_allowlist(replay_test_dir, template_name) -> None:
    """`replay.dump` only writes allowlisted fields plus bookkeeping entries."""
    replay.dump(
        replay_test_dir,
        template_name,
        {
            'cookiecutter': {
                'project_name': 'Demo',
                'api_token': 'secret',
                '_template': 'tests/fake-repo-tmpl',
            },
            '_cookiecutter': {'project_name': 'Demo', 'api_token': 'secret'},
        },
        keep_fields=['project_name'],
    )

    with open(
        replay.get_file_name(replay_test_dir, template_name), encoding='utf-8'
    ) as infile:
        dumped = json.load(infile)

    assert dumped['cookiecutter'] == {
        'project_name': 'Demo',
        '_template': 'tests/fake-repo-tmpl',
    }
    assert dumped['_cookiecutter'] == {'project_name': 'Demo'}


def test_dump_exclude_wins_over_keep(replay_test_dir, template_name, context) -> None:
    """The denylist takes precedence over the allowlist."""
    replay.dump(
        replay_test_dir,
        template_name,
        context,
        keep_fields=['email', 'full_name'],
        exclude_fields=['email'],
    )

    with open(
        replay.get_file_name(replay_test_dir, template_name), encoding='utf-8'
    ) as infile:
        dumped = json.load(infile)

    assert 'email' not in dumped['cookiecutter']
    assert 'full_name' in dumped['cookiecutter']


def test_dump_allowlist_keeps_template_configuration(
    replay_test_dir, template_name
) -> None:
    """Underscore-prefixed template configuration survives an allowlist."""
    replay.dump(
        replay_test_dir,
        template_name,
        {
            'cookiecutter': {
                'project_name': 'Demo',
                'api_token': 'secret',
                '_copy_without_render': ['*.png'],
                '_new_lines': '\n',
            }
        },
        keep_fields=['project_name'],
    )

    with open(
        replay.get_file_name(replay_test_dir, template_name), encoding='utf-8'
    ) as infile:
        dumped = json.load(infile)

    assert dumped['cookiecutter'] == {
        'project_name': 'Demo',
        '_copy_without_render': ['*.png'],
        '_new_lines': '\n',
    }
