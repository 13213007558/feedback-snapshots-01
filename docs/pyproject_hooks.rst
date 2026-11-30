``pyproject_hooks``
===================

.. autoclass:: pyproject_hooks.BuildBackendHookCaller
   :special-members: __init__
   :members:

.. _Subprocess Runners:

Subprocess Runners
------------------

A subprocess runner is a function that is expected to execute the subprocess. They are typically used for controlling how output is presented from the subprocess.

The subprocess runners provided out-of-the-box with this library are:

.. autofunction:: pyproject_hooks.default_subprocess_runner(...)
.. autofunction:: pyproject_hooks.quiet_subprocess_runner(...)

Custom Subprocess Runners
^^^^^^^^^^^^^^^^^^^^^^^^^

It is possible to provide a custom subprocess runner, that behaves differently. The expected protocol for subprocess runners is as follows:

.. function:: subprocess_runner_protocol(cmd, cwd=None, extra_environ=None)
   :noindex:

   :param cmd: The command and arguments to execute, as would be passed to :func:`subprocess.run`.
   :type cmd: typing.Sequence[str]
   :param cwd: The working directory that must be used for the subprocess.
   :type cwd: typing.Optional[str]
   :param extra_environ: Mapping of environment variables (name to value) which must be set for the subprocess execution.
   :type extra_environ: typing.Optional[typing.Mapping[str, str]]

   :rtype: None

Since this codebase is currently Python 3.7-compatible, the type annotation for this protocol is only available to type checkers. To annotate a variable as a subprocess runner, you can do something along the lines of:

.. code-block:: python

   from typing import TYPE_CHECKING

   if TYPE_CHECKING:
      from pyproject_hooks import SubprocessRunner

   # Example usage
   def build(awesome_runner: "SubprocessRunner") -> None:
      ...

Validating hook output
----------------------

By default the hook methods return the backend's value unchanged.  Frontends
that need to check where an artifact came from can pass
``validate_output=True`` to :class:`BuildBackendHookCaller`.  The artifact
hooks are then checked in the frontend process, before their result is returned:

* ``prepare_metadata_for_build_wheel`` and
  ``prepare_metadata_for_build_editable`` must return the name of a directory
  inside the ``metadata_directory`` passed for that call.
* ``build_wheel`` and ``build_editable`` must return the name of a ``.whl``
  file inside the ``wheel_directory`` passed for that call.
* ``build_sdist`` must return the name of an sdist archive inside the
  ``sdist_directory`` passed for that call.

Symlinks and relative components are resolved before the check, so an alias
which stays inside the permitted directory is accepted, while an absolute path,
a ``..`` traversal or a symlink pointing elsewhere is rejected with
:exc:`InvalidHookOutput`.  A value of the wrong kind for the hook (for example
a wheel name returned by a metadata hook) is rejected too.  The successful
return value is still the original string; only calls which opt in are checked.

This is a check of the frontend's view of the artifact path only, not a sandbox
for the backend process.  Backend permissions should be managed by the build
platform independently.

Exceptions
----------

Each exception has public attributes with the same name as their constructors.

.. autoexception:: pyproject_hooks.BackendUnavailable
.. autoexception:: pyproject_hooks.HookMissing
.. autoexception:: pyproject_hooks.UnsupportedOperation
.. autoexception:: pyproject_hooks.InvalidHookOutput
