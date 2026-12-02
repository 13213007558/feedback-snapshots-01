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

Exceptions
----------

Each exception has public attributes with the same name as their constructors.

.. autoexception:: pyproject_hooks.BackendUnavailable
.. autoexception:: pyproject_hooks.HookMissing
.. autoexception:: pyproject_hooks.UnsupportedOperation

Optional probe commitments
--------------------------

Some frontends inspect (probe) a build backend before running the selected
hook in the real hook subprocess. In an intranet build environment an update
may keep the same module name or relative ``backend-path`` while mapping it to
different content, which would silently invalidate an earlier probe.

The :mod:`pyproject_hooks._probe` subpackage provides an *optional* way to turn
a probe into a commitment. It is never imported by ``pyproject_hooks`` itself,
so a frontend that does not use it takes on no extra behaviour or dependency.

A commitment records the backend that was actually imported, the hooks it
exposes (including the fallbacks missing hooks would trigger) and a fingerprint
of the in-tree backend code. Before a hook runs, the backend is probed again in
a separate subprocess and the result is compared to the commitment; any
difference raises :class:`~pyproject_hooks._probe.ProbeCommitmentError` before
the hook subprocess is started.

.. code-block:: python

   from pyproject_hooks import BuildBackendHookCaller
   from pyproject_hooks._probe import ProbeCommitmentError, probe_backend

   commitment = probe_backend(source_dir, "intree_backend", ["backend"])

   # ... possibly after preparing metadata ...
   commitment.record_prepare(metadata_directory)

   try:
       wheel = commitment.call_hook("build_wheel", wheel_directory, {})
   except ProbeCommitmentError as error:
       # The backend changed since the probe; re-probe before continuing.
       for difference in error.differences:
           print(difference)

.. autofunction:: pyproject_hooks._probe.probe_backend

.. autoclass:: pyproject_hooks._probe.ProbeCommitment
   :members:

.. autoexception:: pyproject_hooks._probe.ProbeCommitmentError

