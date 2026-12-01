"""End-to-end checks for staged generation and release manifests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from cookiecutter import generate, manifest
from cookiecutter.exceptions import (
    IncompleteOutputException,
    OutputPathCollisionException,
)
from cookiecutter.main import cookiecutter


def make_template(root: Path) -> Path:
    """Create a template with rendered, copied, nested, and colliding sources."""
    repo = root / 'repo'
    template = repo / '{{cookiecutter.project_slug}}'
    template.mkdir(parents=True)

    (template / 'rendered.txt').write_text(
        'Hello {{ cookiecutter.project_name }}\n', encoding='utf-8'
    )
    nested = template / '{{cookiecutter.package_slug}}'
    nested.mkdir()
    (nested / 'module.py').write_text(
        'NAME = "{{ cookiecutter.project_name }}"\n', encoding='utf-8'
    )
    copied = template / 'assets'
    copied.mkdir()
    (copied / 'raw.txt').write_text(
        'raw {{ cookiecutter.project_name }}\n', encoding='utf-8'
    )
    (template / 'first.txt').write_text(
        'first {{ cookiecutter.project_slug }}\n', encoding='utf-8'
    )
    (template / 'second.txt').write_text(
        'second {{ cookiecutter.project_name }}\n', encoding='utf-8'
    )
    (repo / 'cookiecutter.json').write_text(
        json.dumps(
            {
                'project_slug': 'demo-project',
                'project_name': 'Demo Project',
                'package_slug': 'demo_package',
                '_copy_without_render': ['assets'],
            }
        ),
        encoding='utf-8',
    )
    return repo


def context_for(repo: Path) -> dict[str, object]:
    """Generate the context used by the test templates."""
    return generate.generate_context(str(repo / 'cookiecutter.json'))


def read_tree(root: Path) -> dict[str, bytes]:
    """Read every file under root independently of the manifest."""
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob('*'))
        if path.is_file()
    }


def test_manifest_maps_rendered_copied_and_renamed_sources(tmp_path) -> None:
    """A successful run publishes one consistent tree and a complete manifest."""
    repo = make_template(tmp_path)
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'

    project_dir = Path(
        cookiecutter(
            str(repo),
            no_input=True,
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
        )
    )

    assert project_dir == output_dir / 'demo-project'
    assert not list(output_dir.glob('.*.staging'))
    assert not list(output_dir.glob('.*.previous'))

    data = json.loads(manifest_path.read_text(encoding='utf-8'))
    assert data['status'] == manifest.STATUS_PUBLISHED
    assert data['publishable'] is True
    assert data['release_ready'] is True
    assert data['staged'] is False
    assert data['staging_dir'] is not None
    assert data['counts']['rendered'] == 4
    assert data['counts']['copied'] == 1

    files = {entry['path']: entry for entry in data['files']}
    assert files['rendered.txt']['action'] == manifest.ACTION_RENDER
    assert files['rendered.txt']['renamed'] is False
    assert files['demo_package/module.py']['action'] == manifest.ACTION_RENDER
    assert files['demo_package/module.py']['source_template_path'] == (
        '{{cookiecutter.package_slug}}/module.py'
    )
    assert files['demo_package/module.py']['renamed'] is True
    assert files['assets/raw.txt']['action'] == manifest.ACTION_COPY
    assert files['assets/raw.txt']['source'] == 'assets/raw.txt'

    on_disk = read_tree(project_dir)
    assert on_disk['rendered.txt'] == b'Hello Demo Project\n'
    assert on_disk['demo_package/module.py'] == b'NAME = "Demo Project"\n'
    assert on_disk['assets/raw.txt'] == b'raw {{ cookiecutter.project_name }}\n'

    for relative, entry in files.items():
        output = project_dir / relative
        assert output.is_file()
        assert manifest.sha256_file(output) == entry['sha256']
        if entry['action'] == manifest.ACTION_COPY:
            assert manifest.sha256_file(entry['source_absolute']) == entry['sha256']

    assert manifest.verify_manifest(manifest_path, project_dir) is True
    report = manifest.render_report(manifest_path, project_dir)
    assert 'PUBLISHABLE' in report
    assert '{{cookiecutter.package_slug}}/module.py -> demo_package/module.py' in (
        report
    )
    assert (project_dir / manifest.MANIFEST_INTERNAL_NAME).is_file()
    inside = json.loads(
        (project_dir / manifest.MANIFEST_INTERNAL_NAME).read_text(encoding='utf-8')
    )
    assert inside['status'] == manifest.STATUS_PUBLISHED
    assert manifest.verify_manifest(
        project_dir / manifest.MANIFEST_INTERNAL_NAME, project_dir
    )
    for path in output_dir.iterdir():
        assert not path.name.startswith('.')

    # The manifest content agrees with the tree that is actually on disk.
    for relative, entry in files.items():
        if relative in on_disk:
            assert hashlib.sha256(on_disk[relative]).hexdigest() == entry['sha256']


def test_colliding_names_fail_and_leave_no_published_project(tmp_path) -> None:
    """Two template items expanding to one path abort before publishing."""
    repo = make_template(tmp_path)
    template = next(repo.glob('{{cookiecutter.project_slug}}'))
    (template / 'first.txt').write_text(
        '{{ cookiecutter.project_slug }}.txt\n', encoding='utf-8'
    )
    (template / 'second.txt').write_text(
        '{{ cookiecutter.project_name }}.txt\n', encoding='utf-8'
    )
    # These two distinct template names expand to the same final path.
    (template / '{{cookiecutter.project_slug}}.txt').write_text(
        'three {{ cookiecutter.project_name }}\n', encoding='utf-8'
    )
    (template / '{{cookiecutter.project_slug|lower}}.txt').write_text(
        'four {{ cookiecutter.project_name }}\n', encoding='utf-8'
    )

    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'
    context = context_for(repo)

    with pytest.raises(OutputPathCollisionException) as error:
        generate.generate_files(
            repo_dir=str(repo),
            context=context,
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
        )
    assert error.value.path == 'demo-project.txt'
    assert '{{cookiecutter.project_slug|lower}}.txt' in str(error.value)
    assert '{{cookiecutter.project_slug}}.txt' in str(error.value)

    assert not (output_dir / 'demo-project').exists()
    assert not list(output_dir.glob('*.staging'))
    data = json.loads(manifest_path.read_text(encoding='utf-8'))
    assert data['status'] == manifest.STATUS_FAILED
    assert data['publishable'] is False
    assert data['staged'] is True
    assert data['error']
    assert data['conflicts']
    assert data['conflicts'][0]['path'] == 'demo-project.txt'
    assert manifest.verify_manifest(manifest_path) is False
    with pytest.raises(IncompleteOutputException):
        manifest.assert_publishable(manifest_path)


def test_partial_write_failure_is_not_publishable(tmp_path) -> None:
    """A failure after some files are written keeps them staged, never published."""
    repo = make_template(tmp_path)
    template = next(repo.glob('{{cookiecutter.project_slug}}'))
    # This file renders late and references a missing variable, so earlier
    # files have already been written when generation stops.
    (template / 'z-broken.txt').write_text(
        '{{ cookiecutter.project_name }} {{ cookiecutter.missing_value }}\n',
        encoding='utf-8',
    )

    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'
    context = context_for(repo)

    with pytest.raises(Exception) as error:
        generate.generate_files(
            repo_dir=str(repo),
            context=context,
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
        )
    assert 'missing_value' in str(error.value)

    project_dir = output_dir / 'demo-project'
    assert not project_dir.exists()
    assert not list(output_dir.glob('*.staging'))
    data = json.loads(manifest_path.read_text(encoding='utf-8'))
    assert data['status'] == manifest.STATUS_FAILED
    assert data['publishable'] is False
    assert data['staged'] is True
    assert data['published_files'] == []
    assert data['staged_files']
    assert 'rendered.txt' in data['staged_files']
    assert 'z-broken.txt' not in data['staged_files']
    assert data['error']
    sources = {
        (item['action'], item['source']): item['outputs']
        for item in data['sources']
    }
    assert sources[('render', 'rendered.txt')] == ['rendered.txt']
    assert sources[('copy', 'assets/raw.txt')] == ['assets/raw.txt']
    assert manifest.verify_manifest(manifest_path) is False

    # A failed run never exposes a half-written project directory.
    assert [path.name for path in output_dir.iterdir()] == []


def test_keep_project_on_failure_leaves_explicit_failed_tree(tmp_path) -> None:
    """Keeping a failed tree is allowed only under a failed manifest."""
    repo = make_template(tmp_path)
    template = next(repo.glob('{{cookiecutter.project_slug}}'))
    (template / 'z-broken.txt').write_text(
        '{{ cookiecutter.missing_value }}\n', encoding='utf-8'
    )
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'

    with pytest.raises(Exception):
        generate.generate_files(
            repo_dir=str(repo),
            context=context_for(repo),
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
            keep_project_on_failure=True,
        )

    project_dir = output_dir / 'demo-project'
    assert project_dir.is_dir()
    data = json.loads(manifest_path.read_text(encoding='utf-8'))
    assert data['status'] == manifest.STATUS_FAILED
    assert data['publishable'] is False
    inside = json.loads(
        (project_dir / manifest.MANIFEST_INTERNAL_NAME).read_text(encoding='utf-8')
    )
    assert inside['status'] == manifest.STATUS_FAILED
    assert manifest.verify_manifest(manifest_path, project_dir) is False
    with pytest.raises(IncompleteOutputException):
        manifest.assert_publishable(manifest_path, project_dir)
    # More files than the two template files? No: exactly what was written.
    assert not (project_dir / 'z-broken.txt').exists()


def test_overwrite_preserves_untouched_files_with_provenance(tmp_path) -> None:
    """Overwriting carries old files forward and marks them as preserved."""
    repo = make_template(tmp_path)
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    project_dir = output_dir / 'demo-project'
    project_dir.mkdir()
    (project_dir / 'local-notes.txt').write_text('keep me\n', encoding='utf-8')
    (project_dir / 'rendered.txt').write_text('old\n', encoding='utf-8')

    manifest_path = tmp_path / 'release-manifest.json'
    generate.generate_files(
        repo_dir=str(repo),
        context=context_for(repo),
        output_dir=str(output_dir),
        overwrite_if_exists=True,
        manifest_path=str(manifest_path),
    )

    assert (project_dir / 'local-notes.txt').read_text(encoding='utf-8') == 'keep me\n'
    assert (project_dir / 'rendered.txt').read_text(encoding='utf-8') == (
        'Hello Demo Project\n'
    )
    data = json.loads(manifest_path.read_text(encoding='utf-8'))
    files = {entry['path']: entry for entry in data['files']}
    assert files['local-notes.txt']['action'] == manifest.ACTION_PRESERVED
    assert files['local-notes.txt']['source'] == 'existing-output'
    assert files['rendered.txt']['action'] == manifest.ACTION_RENDER
    assert manifest.verify_manifest(manifest_path, project_dir) is True


def test_removed_upstream_file_is_not_carried_into_publishable_tree(tmp_path) -> None:
    """A preserved file deleted by a failing run is dropped from the manifest."""
    repo = make_template(tmp_path)
    template = next(repo.glob('{{cookiecutter.project_slug}}'))
    (template / 'z-broken.txt').write_text(
        '{{ cookiecutter.missing_value }}\n', encoding='utf-8'
    )
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    project_dir = output_dir / 'demo-project'
    project_dir.mkdir()
    (project_dir / 'local-notes.txt').write_text('keep me\n', encoding='utf-8')

    manifest_path = tmp_path / 'release-manifest.json'
    with pytest.raises(Exception):
        generate.generate_files(
            repo_dir=str(repo),
            context=context_for(repo),
            output_dir=str(output_dir),
            overwrite_if_exists=True,
            manifest_path=str(manifest_path),
        )
    data = json.loads(manifest_path.read_text(encoding='utf-8'))
    paths = {entry['path'] for entry in data['files']}
    assert 'local-notes.txt' in paths
    assert 'rendered.txt' in paths

    # The original directory is untouched by the failed overwrite.
    assert (project_dir / 'local-notes.txt').read_text(encoding='utf-8') == 'keep me\n'
    assert sorted(path.name for path in project_dir.iterdir()) == ['local-notes.txt']
    assert data['status'] == manifest.STATUS_FAILED


def test_tampered_published_tree_fails_verification(tmp_path) -> None:
    """Verification detects both modified content and missing files."""
    repo = make_template(tmp_path)
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'
    project_dir = Path(
        cookiecutter(
            str(repo),
            no_input=True,
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
        )
    )
    assert manifest.verify_manifest(manifest_path, project_dir) is True

    (project_dir / 'rendered.txt').write_text('tampered\n', encoding='utf-8')
    assert manifest.verify_manifest(manifest_path, project_dir) is False

    (project_dir / 'rendered.txt').unlink()
    assert manifest.verify_manifest(manifest_path, project_dir) is False
    with pytest.raises(IncompleteOutputException):
        manifest.assert_publishable(manifest_path, project_dir)


def test_copied_directory_collision_names_both_sources(tmp_path) -> None:
    """A copied directory and a rendered directory cannot share a path."""
    repo = tmp_path / 'repo'
    template = repo / '{{cookiecutter.project_slug}}'
    template.mkdir(parents=True)
    rendered = template / '{{cookiecutter.package_slug}}'
    rendered.mkdir()
    (rendered / 'module.py').write_text('x = 1\n', encoding='utf-8')
    copied = template / 'assets'
    copied.mkdir()
    (copied / 'raw.txt').write_text('raw\n', encoding='utf-8')
    second = template / '{{cookiecutter.other_dir}}'
    second.mkdir()
    (second / 'other.txt').write_text('other\n', encoding='utf-8')
    (repo / 'cookiecutter.json').write_text(
        json.dumps(
            {
                'project_slug': 'demo-project',
                'package_slug': 'assets',
                'other_dir': 'assets',
                '_copy_without_render': ['assets'],
            }
        ),
        encoding='utf-8',
    )
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'

    with pytest.raises(OutputPathCollisionException) as error:
        generate.generate_files(
            repo_dir=str(repo),
            context=context_for(repo),
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
        )
    assert error.value.path == 'assets'
    assert not (output_dir / 'demo-project').exists()
    assert not list(output_dir.glob('.*.staging'))
    assert manifest.verify_manifest(manifest_path) is False


def test_cli_manifest_report_lists_sources(tmp_path) -> None:
    """The CLI can print the manifest inventory for a release."""
    from click.testing import CliRunner

    from cookiecutter.cli import main

    cli_runner = CliRunner()
    repo = make_template(tmp_path)
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release.json'
    result = cli_runner.invoke(
        main,
        [
            str(repo),
            '--no-input',
            '--default-config',
            '--output-dir',
            str(output_dir),
            '--manifest-path',
            str(manifest_path),
            '--manifest-report',
        ],
    )
    assert result.exit_code == 0, result.output
    assert 'Status: published (PUBLISHABLE)' in result.output
    assert '{{cookiecutter.package_slug}}/module.py -> demo_package/module.py' in (
        result.output
    )


def test_keep_failure_does_not_replace_previous_complete_tree(tmp_path) -> None:
    """A failed overwrite never clobbers an existing published project."""
    repo = make_template(tmp_path)
    output_dir = tmp_path / 'out'
    output_dir.mkdir()
    manifest_path = tmp_path / 'release-manifest.json'
    project_dir = Path(
        cookiecutter(
            str(repo),
            no_input=True,
            output_dir=str(output_dir),
            manifest_path=str(manifest_path),
        )
    )
    before = {
        path.relative_to(project_dir).as_posix(): path.read_bytes()
        for path in project_dir.rglob('*')
        if path.is_file()
    }

    template = next(repo.glob('{{cookiecutter.project_slug}}'))
    (template / 'z-broken.txt').write_text(
        '{{ cookiecutter.missing_value }}\n', encoding='utf-8'
    )
    with pytest.raises(Exception):
        generate.generate_files(
            repo_dir=str(repo),
            context=context_for(repo),
            output_dir=str(output_dir),
            overwrite_if_exists=True,
            manifest_path=str(manifest_path),
            keep_project_on_failure=True,
        )

    after = {
        path.relative_to(project_dir).as_posix(): path.read_bytes()
        for path in project_dir.rglob('*')
        if path.is_file()
    }
    assert after == before
    assert (output_dir / 'demo-project.failed').is_dir()
    assert (output_dir / 'demo-project.failed' / 'first.txt').exists()
    failed_manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    assert failed_manifest['status'] == manifest.STATUS_FAILED
    assert manifest.verify_manifest(manifest_path) is False
