Release Manifests
=================

Cookiecutter writes a project into a staging directory first. Only after every
written file has been recorded and verified does it rename that directory into
place. A failed run therefore never leaves a half-written project at the
destination path.

Each run also writes a JSON manifest describing the release inside the project
as ``.cookiecutter-manifest.json``. Use ``--manifest-path`` (or the
``manifest_path`` argument of the Python API) to write an additional copy
somewhere else; on failure, that path records the incomplete run.

Manifest Contents
-----------------

.. code-block:: json

    {
      "schema_version": 1,
      "status": "published",
      "publishable": true,
      "release_ready": true,
      "staged": false,
      "project_dir": "/path/to/output/my-project",
      "staging_dir": "/path/to/output/.my-project.<id>.staging",
      "counts": {"total": 3, "rendered": 2, "copied": 1},
      "files": [
        {
          "path": "my_project/module.py",
          "action": "render",
          "source": "{{cookiecutter.package_slug}}/module.py",
          "source_template_path": "{{cookiecutter.package_slug}}/module.py",
          "source_sha256": "...",
          "sha256": "...",
          "state": "published",
          "renamed": true
        }
      ],
      "staged_files": [],
      "published_files": ["my_project/module.py"],
      "conflicts": [],
      "error": null
    }

Every ``files`` entry describes one final path and how it was produced:

``render``
    A text file rendered through Jinja. ``source`` is the template file relative
    to the template directory; ``renamed`` is true when the rendered path
    differs from the source path.

``copy``
    A file copied byte-for-byte. This covers binaries, files matched by
    ``_copy_without_render``, and every file inside a copied directory. The
    recorded ``sha256`` must equal the hash of both the output and its source.

``preserved``
    A file that already existed in the output directory and was not produced by
    the template. It is carried forward only when overwriting.

``hook``
    A file created or changed by a ``pre_gen_project`` or ``post_gen_project``
    hook.

``status`` is ``published`` only for a complete release. A run that is refused
for a path conflict, or that fails after writing some files, writes ``status:
"failed"`` with ``publishable: false``. Its entries are listed under
``staged_files`` and ``published_files`` is empty. Such a manifest must not be
treated as a release artifact.

Path Collisions
---------------

Two template items may not produce the same final path. This includes a plain
file colliding with another file, a copied directory colliding with a rendered
directory, and a file whose path is also used as a directory. Cookiecutter
checks this before writing, names both template sources in
``OutputPathCollisionException``, and aborts without publishing.

Verifying a Release
-------------------

``cookiecutter.manifest.verify_manifest()`` checks that a manifest is published
and that every recorded file exists with the recorded hash. Copied files must
still match their source, and every file in the project directory must be
listed. ``assert_publishable()`` raises ``IncompleteOutputException`` instead
of returning ``False``:

.. code-block:: python

    from cookiecutter.manifest import assert_publishable, verify_manifest

    ok = verify_manifest(
        "output/my-project/.cookiecutter-manifest.json", "output/my-project"
    )
    assert_publishable(
        "output/my-project/.cookiecutter-manifest.json", "output/my-project"
    )

A report produced from the manifest lists each source and the final files it
produced. The top-level ``sources`` key groups entries the same way.

Keeping Failed Trees
--------------------

With ``--keep-project-on-failure``, the partial tree is moved to the project
path for inspection. Its manifest still says ``status: "failed"``, and
verification keeps returning ``False``. If the project path already held a
complete tree, the partial tree is kept beside it as ``<project>.failed``
instead, so a failed rerun never replaces a previous release. Without that
flag, the staging tree is removed. If ``--manifest-path`` was given, that path
keeps the failure inventory.
