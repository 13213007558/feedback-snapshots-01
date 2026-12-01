"""Functions for generating a project from a project template."""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import shutil
import uuid
import warnings
from collections import OrderedDict
from pathlib import Path
from typing import Any

from binaryornot.check import is_binary
from jinja2 import Environment, FileSystemLoader
from jinja2.exceptions import TemplateSyntaxError, UndefinedError
from rich.prompt import InvalidResponse

from cookiecutter.exceptions import (
    ContextDecodingException,
    EmptyDirNameException,
    IncompleteOutputException,
    OutputDirExistsException,
    UndefinedVariableInTemplate,
)
from cookiecutter.find import find_template
from cookiecutter.hooks import run_hook_from_repo_dir
from cookiecutter.manifest import (
    ACTION_COPY,
    ACTION_RENDER,
    MANIFEST_INTERNAL_NAME,
    STATE_PUBLISHED,
    STATE_STAGED,
    STATUS_FAILED,
    STATUS_PUBLISHED,
    STATUS_STAGED,
    ManifestBuilder,
    normalize_relative_path,
    sha256_file,
    tree_errors,
    write_manifest,
)
from cookiecutter.prompt import YesNoPrompt
from cookiecutter.utils import (
    create_env_with_context,
    make_sure_path_exists,
    rmtree,
    work_in,
)

logger = logging.getLogger(__name__)


def is_copy_only_path(path: str, context: dict[str, Any]) -> bool:
    """Check whether the given `path` should only be copied and not rendered.

    Returns True if `path` matches a pattern in the given `context` dict,
    otherwise False.

    :param path: A file-system path referring to a file or dir that
        should be rendered or just copied.
    :param context: cookiecutter context.
    """
    try:
        for dont_render in context['cookiecutter']['_copy_without_render']:
            if fnmatch.fnmatch(path, dont_render):
                return True
    except KeyError:
        return False

    return False


def apply_overwrites_to_context(
    context: dict[str, Any],
    overwrite_context: dict[str, Any],
    *,
    in_dictionary_variable: bool = False,
) -> None:
    """Modify the given context in place based on the overwrite_context."""
    for variable, overwrite in overwrite_context.items():
        if variable not in context:
            if not in_dictionary_variable:
                # We are dealing with a new variable on first level, ignore
                continue
            # We are dealing with a new dictionary variable in a deeper level
            context[variable] = overwrite

        context_value = context[variable]
        if isinstance(context_value, list):
            if in_dictionary_variable:
                context[variable] = overwrite
                continue
            if isinstance(overwrite, list):
                # We are dealing with a multichoice variable
                # Let's confirm all choices are valid for the given context
                if set(overwrite).issubset(set(context_value)):
                    context[variable] = overwrite
                else:
                    msg = (
                        f"{overwrite} provided for multi-choice variable "
                        f"{variable}, but valid choices are {context_value}"
                    )
                    raise ValueError(msg)
            else:
                # We are dealing with a choice variable
                if overwrite in context_value:
                    # This overwrite is actually valid for the given context
                    # Let's set it as default (by definition first item in list)
                    # see ``cookiecutter.prompt.prompt_choice_for_config``
                    context_value.remove(overwrite)
                    context_value.insert(0, overwrite)
                else:
                    msg = (
                        f"{overwrite} provided for choice variable "
                        f"{variable}, but the choices are {context_value}."
                    )
                    raise ValueError(msg)
        elif isinstance(context_value, dict) and isinstance(overwrite, dict):
            # Partially overwrite some keys in original dict
            apply_overwrites_to_context(
                context_value, overwrite, in_dictionary_variable=True
            )
            context[variable] = context_value
        elif isinstance(context_value, bool) and isinstance(overwrite, str):
            # We are dealing with a boolean variable
            # Convert overwrite to its boolean counterpart
            try:
                context[variable] = YesNoPrompt().process_response(overwrite)
            except InvalidResponse as err:
                msg = (
                    f"{overwrite} provided for variable "
                    f"{variable} could not be converted to a boolean."
                )
                raise ValueError(msg) from err
        else:
            # Simply overwrite the value for this variable
            context[variable] = overwrite


def generate_context(
    context_file: str = 'cookiecutter.json',
    default_context: dict[str, Any] | None = None,
    extra_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate the context for a Cookiecutter project template.

    Loads the JSON file as a Python object, with key being the JSON filename.

    :param context_file: JSON file containing key/value pairs for populating
        the cookiecutter's variables.
    :param default_context: Dictionary containing config to take into account.
    :param extra_context: Dictionary containing configuration overrides
    """
    context = OrderedDict([])

    try:
        with open(context_file, encoding='utf-8') as file_handle:
            obj = json.load(file_handle, object_pairs_hook=OrderedDict)
    except ValueError as e:
        # JSON decoding error.  Let's throw a new exception that is more
        # friendly for the developer or user.
        full_fpath = os.path.abspath(context_file)
        json_exc_message = str(e)
        our_exc_message = (
            f"JSON decoding error while loading '{full_fpath}'. "
            f"Decoding error details: '{json_exc_message}'"
        )
        raise ContextDecodingException(our_exc_message) from e

    # Add the Python object to the context dictionary
    file_name = os.path.split(context_file)[1]
    file_stem = file_name.split('.')[0]
    context[file_stem] = obj

    # Overwrite context variable defaults with the default context from the
    # user's global config, if available
    if default_context:
        try:
            apply_overwrites_to_context(obj, default_context)
        except ValueError as error:
            warnings.warn(f"Invalid default received: {error}")
    if extra_context:
        apply_overwrites_to_context(obj, extra_context)

    logger.debug('Context generated is %s', context)
    return context


def _render_output_path(
    infile: str,
    context: dict[str, Any],
    env: Environment,
) -> str | None:
    """Render a template file name into a safe project-relative path.

    Returns ``None`` when the rendered name is empty. Unsafe paths raise
    :class:`~cookiecutter.exceptions.UnsafeOutputPathException`.
    """
    rendered = env.from_string(infile).render(**context)
    if not rendered.strip():
        logger.debug('The resulting file name is empty: %s', infile)
        return None
    return normalize_relative_path(rendered)


def generate_file(
    project_dir: str,
    infile: str,
    context: dict[str, Any],
    env: Environment,
    skip_if_file_exists: bool = False,
    *,
    manifest: ManifestBuilder | None = None,
    source_root: Path | str | None = None,
) -> str | None:
    """Render filename of infile as name of outfile, handle infile correctly.

    Dealing with infile appropriately:

        a. If infile is a binary file, copy it over without rendering.
        b. If infile is a text file, render its contents and write the
           rendered infile to outfile.

    Precondition:

        When calling `generate_file()`, the root template dir must be the
        current working directory. Using `utils.work_in()` is the recommended
        way to perform this directory change.

    :param project_dir: Absolute path to the resulting generated project.
    :param infile: Input file to generate the file from. Relative to the root
        template dir.
    :param context: Dict for populating the cookiecutter's variables.
    :param env: Jinja2 template execution environment.
    :param manifest: Optional provenance collector for the generated file.
    :param source_root: Template root used to describe the source in a manifest.
    :returns: The generated path relative to ``project_dir``, or ``None`` if
        the file was skipped or the rendered name was empty.
    """
    logger.debug('Processing file %s', infile)

    relative = _render_output_path(infile, context, env)
    if relative is None:
        return None
    outfile = os.path.join(project_dir, relative)

    source_path = Path(infile).absolute()
    source = str(source_path)
    if source_root is not None:
        try:
            source = source_path.relative_to(Path(source_root).resolve()).as_posix()
        except ValueError:
            pass

    if os.path.isdir(outfile):
        logger.debug('The resulting file name is a directory: %s', outfile)
        return None
    if skip_if_file_exists and os.path.exists(outfile):
        logger.debug('The resulting file already exists: %s', outfile)
        return None

    if manifest is not None:
        # Reserve the path before rendering content so a collision aborts
        # before any partially rendered file is written.
        manifest.claim(relative, source)

    logger.debug('Created file at %s', outfile)

    # Just copy over binary files. Don't render.
    logger.debug("Check %s to see if it's a binary", infile)
    if is_binary(infile):
        logger.debug('Copying binary %s to %s without rendering', infile, outfile)
        shutil.copyfile(infile, outfile)
        shutil.copymode(infile, outfile)
        if manifest is not None:
            manifest.record(
                relative,
                action=ACTION_COPY,
                source=source,
                source_absolute=str(source_path),
                source_template_path=infile.replace(os.path.sep, '/'),
                source_sha256=sha256_file(source_path),
                copy_kind='binary',
            )
        return relative

    # Force fwd slashes on Windows for get_template
    # This is a by-design Jinja issue
    infile_fwd_slashes = infile.replace(os.path.sep, '/')

    # Render the file
    try:
        tmpl = env.get_template(infile_fwd_slashes)
    except TemplateSyntaxError as exception:
        # Disable translated so that printed exception contains verbose
        # information about syntax error location
        exception.translated = False
        raise
    rendered_file = tmpl.render(**context)

    if context['cookiecutter'].get('_new_lines', False):
        # Use `_new_lines` from context, if configured.
        newline = context['cookiecutter']['_new_lines']
        logger.debug('Using configured newline character %s', repr(newline))
    else:
        # Detect original file newline to output the rendered file.
        # Note that newlines can be a tuple if file contains mixed line endings.
        # In this case, we pick the first line ending we detected.
        with open(infile, encoding='utf-8') as rd:
            rd.readline()  # Read only the first line to load a 'newlines' value.
        newline = rd.newlines[0] if isinstance(rd.newlines, tuple) else rd.newlines
        logger.debug('Using detected newline character %s', repr(newline))

    logger.debug('Writing contents to file %s', outfile)

    with open(outfile, 'w', encoding='utf-8', newline=newline) as fh:
        fh.write(rendered_file)

    # Apply file permissions to output file
    shutil.copymode(infile, outfile)

    if manifest is not None:
        manifest.record(
            relative,
            action=ACTION_RENDER,
            source=source,
            source_absolute=str(source_path),
            source_template_path=infile.replace(os.path.sep, '/'),
            source_sha256=sha256_file(source_path),
        )
    return relative


def render_and_create_dir(
    dirname: str,
    context: dict[str, Any],
    output_dir: Path | str,
    environment: Environment,
    overwrite_if_exists: bool = False,
) -> tuple[Path, bool]:
    """Render name of a directory, create the directory, return its path."""
    if not dirname or dirname == "":
        msg = 'Error: directory name is empty'
        raise EmptyDirNameException(msg)

    name_tmpl = environment.from_string(dirname)
    rendered_dirname = name_tmpl.render(**context)

    dir_to_create = Path(output_dir, rendered_dirname)

    logger.debug(
        'Rendered dir %s must exist in output_dir %s', dir_to_create, output_dir
    )

    output_dir_exists = dir_to_create.exists()

    if output_dir_exists:
        if overwrite_if_exists:
            logger.debug(
                'Output directory %s already exists, overwriting it', dir_to_create
            )
        else:
            msg = f'Error: "{dir_to_create}" directory already exists'
            raise OutputDirExistsException(msg)
    else:
        make_sure_path_exists(dir_to_create)

    return dir_to_create, not output_dir_exists


def _run_hook_from_repo_dir(
    repo_dir: str,
    hook_name: str,
    project_dir: Path | str,
    context: dict[str, Any],
    delete_project_on_failure: bool,
) -> None:
    """Run hook from repo directory, clean project directory if hook fails.

    :param repo_dir: Project template input directory.
    :param hook_name: The hook to execute.
    :param project_dir: The directory to execute the script from.
    :param context: Cookiecutter project context.
    :param delete_project_on_failure: Delete the project directory on hook
        failure?
    """
    warnings.warn(
        "The '_run_hook_from_repo_dir' function is deprecated, "
        "use 'cookiecutter.hooks.run_hook_from_repo_dir' instead",
        DeprecationWarning,
        2,
    )
    run_hook_from_repo_dir(
        repo_dir, hook_name, project_dir, context, delete_project_on_failure
    )


def _resolve_project_dir(
    unrendered_dir: str,
    context: dict[str, Any],
    output_dir: Path | str,
    env: Environment,
    overwrite_if_exists: bool,
) -> Path:
    """Render the final project directory without creating it."""
    if not unrendered_dir:
        msg = 'Error: directory name is empty'
        raise EmptyDirNameException(msg)
    try:
        rendered = env.from_string(unrendered_dir).render(**context)
    except UndefinedError as err:
        msg = f"Unable to create project directory '{unrendered_dir}'"
        raise UndefinedVariableInTemplate(msg, err, context) from err
    project_dir = Path(output_dir, rendered)
    if project_dir.exists() and not overwrite_if_exists:
        msg = f'Error: "{project_dir}" directory already exists'
        raise OutputDirExistsException(msg)
    return project_dir


def _manifest_paths(manifest_path: Path | str | None) -> list[Path]:
    """Return external manifest paths requested by the caller."""
    if manifest_path is None:
        return []
    return [Path(manifest_path)]


def _write_failure_manifest(
    builder: ManifestBuilder,
    project_dir: Path,
    staging_dir: Path,
    manifest_path: Path | str | None,
    error: BaseException,
) -> None:
    """Record a failed run without claiming the staged tree is publishable."""
    builder.forget_missing()
    builder.refresh()
    builder.set_state(STATE_STAGED)
    manifest = builder.build(
        STATUS_FAILED, publishable=False, error=f'{type(error).__name__}: {error}'
    )
    for path in _manifest_paths(manifest_path):
        try:
            write_manifest(path, manifest)
        except OSError:
            logger.exception('Unable to write failure manifest to %s', path)
    internal = Path(staging_dir) / MANIFEST_INTERNAL_NAME
    if Path(staging_dir).is_dir():
        try:
            write_manifest(internal, manifest)
        except OSError:
            logger.exception('Unable to write failure manifest to %s', internal)


def _publish_staging(
    staging_dir: Path,
    project_dir: Path,
    manifest_path: Path | str | None,
    builder: ManifestBuilder,
) -> None:
    """Verify the staged tree and atomically make it the project directory."""
    builder.forget_missing()
    builder.refresh()
    staging_manifest = builder.build(STATUS_STAGED, publishable=False)
    errors = tree_errors(staging_manifest, staging_dir)
    if errors:
        msg = '; '.join(errors)
        raise IncompleteOutputException(msg)

    builder.set_state(STATE_PUBLISHED)
    published = builder.build(STATUS_PUBLISHED, publishable=True)
    write_manifest(staging_dir / MANIFEST_INTERNAL_NAME, published)

    backup_dir: Path | None = None
    if project_dir.exists():
        backup_dir = project_dir.with_name(
            f'.{project_dir.name}.{uuid.uuid4().hex}.previous'
        )
        os.replace(project_dir, backup_dir)
    try:
        os.replace(staging_dir, project_dir)
    except BaseException:
        if backup_dir is not None:
            os.replace(backup_dir, project_dir)
        else:
            try:
                rmtree(staging_dir)
            except OSError:
                logger.exception('Unable to clean up staging dir %s', staging_dir)
        raise

    try:
        for path in _manifest_paths(manifest_path):
            write_manifest(path, published)
    except BaseException:
        # Do not leave a published tree without its release manifest.
        failed_staging = project_dir.with_name(
            f'.{project_dir.name}.{uuid.uuid4().hex}.staging'
        )
        os.replace(project_dir, failed_staging)
        if backup_dir is not None:
            os.replace(backup_dir, project_dir)
        try:
            rmtree(failed_staging)
        except OSError:
            logger.exception('Unable to clean up staging dir %s', failed_staging)
        raise

    if backup_dir is not None:
        rmtree(backup_dir)


def generate_files(
    repo_dir: Path | str,
    context: dict[str, Any] | None = None,
    output_dir: Path | str = '.',
    overwrite_if_exists: bool = False,
    skip_if_file_exists: bool = False,
    accept_hooks: bool = True,
    keep_project_on_failure: bool = False,
    manifest_path: Path | str | None = None,
) -> str:
    """Render the templates and saves them to files.

    Files are written to a staging directory first. A manifest records the
    source of every final file and detects two template items rendering to
    the same path. Only after the staged tree matches the manifest is it
    moved to ``output_dir`` in one atomic rename.

    :param repo_dir: Project template input directory.
    :param context: Dict for populating the template's variables.
    :param output_dir: Where to output the generated project dir into.
    :param overwrite_if_exists: Overwrite the contents of the output directory
        if it exists.
    :param skip_if_file_exists: Skip the files in the corresponding directories
        if they already exist
    :param accept_hooks: Accept pre and post hooks if set to `True`.
    :param keep_project_on_failure: If `True` keep generated project directory even when
        generation fails. A failed rerun keeps its partial tree beside an
        existing project as ``<project>.failed``.
    :param manifest_path: Additional path where the release manifest is written.
        Every run records its inventory inside the project as
        ``.cookiecutter-manifest.json``. A failure is recorded at this path
        when supplied.
    :returns: Absolute path to the published project directory.
    """
    context = context or OrderedDict([])

    env = create_env_with_context(context)

    template_dir = find_template(repo_dir, env)
    logger.debug('Generating project from %s...', template_dir)

    unrendered_dir = os.path.split(template_dir)[1]
    project_dir = _resolve_project_dir(
        unrendered_dir, context, output_dir, env, overwrite_if_exists
    )
    project_dir = Path(os.path.abspath(project_dir))

    make_sure_path_exists(output_dir)
    staging_dir = Path(output_dir).resolve() / (
        f'.{project_dir.name}.{uuid.uuid4().hex}.staging'
    )
    staging_dir.mkdir()

    builder = ManifestBuilder(
        project_name=project_dir.name,
        project_dir=project_dir,
        staging_dir=staging_dir,
        template_dir=template_dir,
        repo_dir=repo_dir,
    )

    project_existed = project_dir.is_dir()

    # Preserve files that are not produced by the template when overwriting.
    if project_existed:
        shutil.copytree(project_dir, staging_dir, dirs_exist_ok=True)
        builder.record_preserved_tree(staging_dir)

    delete_project_on_failure = False
    try:
        builder.refresh()
        if accept_hooks:
            run_hook_from_repo_dir(
                repo_dir,
                'pre_gen_project',
                staging_dir,
                context,
                delete_project_on_failure,
            )
            builder.reconcile_hook('pre_gen_project')
            builder.refresh()

        with work_in(template_dir):
            env.loader = FileSystemLoader(['.', '../templates'])

            for root, dirs, files in os.walk('.'):
                # We must separate the two types of dirs into different lists.
                # The reason is that we don't want ``os.walk`` to go through the
                # unrendered directories, since they will just be copied.
                copy_dirs = []
                render_dirs = []

                for d in sorted(dirs):
                    d_ = os.path.normpath(os.path.join(root, d))
                    # We check the full path, because that's how it can be
                    # specified in the ``_copy_without_render`` setting, but
                    # we store just the dir name
                    if is_copy_only_path(d_, context):
                        logger.debug('Found copy only path %s', d)
                        copy_dirs.append(d)
                    else:
                        render_dirs.append(d)

                for copy_dir in copy_dirs:
                    indir = os.path.normpath(os.path.join(root, copy_dir))
                    rendered_outdir = env.from_string(indir).render(**context)
                    relative_outdir = normalize_relative_path(rendered_outdir)
                    outdir = staging_dir / relative_outdir
                    logger.debug(
                        'Copying dir %s to %s without rendering', indir, outdir
                    )

                    source = Path(indir).resolve()
                    try:
                        source_label = source.relative_to(
                            Path(template_dir).resolve()
                        ).as_posix()
                    except ValueError:
                        source_label = str(source)
                    # Claim before removing anything so a collision cannot
                    # destroy the other template item's output.
                    builder.record_copied_dir(
                        relative_outdir,
                        source=source_label,
                        source_absolute=str(source),
                    )
                    if os.path.isdir(outdir):
                        shutil.rmtree(outdir)
                    shutil.copytree(indir, outdir)

                # We mutate ``dirs``, because we only want to go through these
                # dirs recursively
                dirs[:] = render_dirs
                for d in dirs:
                    unrendered_dir = os.path.join(root, d)
                    try:
                        rendered_dir = env.from_string(unrendered_dir).render(
                            **context
                        )
                    except UndefinedError as err:
                        _dir = os.path.relpath(
                            os.path.join(project_dir, root, d), output_dir
                        )
                        msg = f"Unable to create directory '{_dir}'"
                        raise UndefinedVariableInTemplate(
                            msg, err, context
                        ) from err
                    relative_dir = normalize_relative_path(rendered_dir)
                    source_dir = unrendered_dir.replace(os.path.sep, '/')
                    try:
                        source_dir = (
                            Path(unrendered_dir)
                            .resolve()
                            .relative_to(Path(template_dir).resolve())
                            .as_posix()
                        )
                    except ValueError:
                        pass
                    builder.claim_dir(relative_dir, source_dir)
                    make_sure_path_exists(staging_dir / relative_dir)

                for f in sorted(files):
                    infile = os.path.normpath(os.path.join(root, f))
                    if is_copy_only_path(infile, context):
                        relative = _render_output_path(infile, context, env)
                        if relative is None:
                            continue
                        if relative in builder.entries and skip_if_file_exists:
                            logger.debug(
                                'The resulting file already exists: %s', relative
                            )
                            continue
                        outfile = staging_dir / relative
                        logger.debug(
                            'Copying file %s to %s without rendering',
                            infile,
                            outfile,
                        )
                        source = Path(infile).resolve()
                        try:
                            source_label = source.relative_to(
                                Path(template_dir).resolve()
                            ).as_posix()
                        except ValueError:
                            source_label = str(source)
                        builder.record(
                            relative,
                            action=ACTION_COPY,
                            source=source_label,
                            source_absolute=str(source),
                            source_template_path=infile.replace(os.path.sep, '/'),
                            source_sha256=sha256_file(source),
                            copy_kind='file',
                        )
                        shutil.copyfile(infile, outfile)
                        shutil.copymode(infile, outfile)
                        continue
                    try:
                        generate_file(
                            str(staging_dir),
                            infile,
                            context,
                            env,
                            skip_if_file_exists,
                            manifest=builder,
                            source_root=template_dir,
                        )
                    except UndefinedError as err:
                        msg = f"Unable to create file '{infile}'"
                        raise UndefinedVariableInTemplate(
                            msg, err, context
                        ) from err

        builder.refresh()
        if accept_hooks:
            run_hook_from_repo_dir(
                repo_dir,
                'post_gen_project',
                staging_dir,
                context,
                delete_project_on_failure,
            )
            builder.reconcile_hook('post_gen_project')

        _publish_staging(staging_dir, project_dir, manifest_path, builder)
    except BaseException as error:
        _write_failure_manifest(
            builder, project_dir, staging_dir, manifest_path, error
        )
        if keep_project_on_failure and staging_dir.exists():
            # Keep the partial tree only under an explicit failed manifest.
            keep_at = project_dir
            if project_existed:
                # Never replace a previously complete tree with a failed run.
                keep_at = project_dir.with_name(
                    f'{project_dir.name}.failed'
                )
                if keep_at.exists():
                    rmtree(keep_at)
            try:
                os.replace(staging_dir, keep_at)
                logger.warning('Kept failed project at %s', keep_at)
            except OSError:
                logger.exception('Unable to keep failed project at %s', keep_at)
        elif staging_dir.exists():
            rmtree(staging_dir)
        raise

    logger.info('Published project at %s', project_dir)
    return str(project_dir)
