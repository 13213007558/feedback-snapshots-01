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

Failure reporting
-----------------

A :class:`pyproject_hooks.FailureReporter` can be attached to a hook caller
(through the constructor or the
:meth:`~pyproject_hooks.BuildBackendHookCaller.failure_reporter` context
manager) to feed two independent channels whenever a hook call fails:

* a **public channel** receives a :class:`pyproject_hooks.BuildFailureEvent`
  containing only an allow-list of safe, primitive fields: the hook name, a
  stable :class:`~pyproject_hooks.Stage`, an approved
  :class:`~pyproject_hooks.DiagnosticCode`, an optional process exit code and
  the names of any withheld fields. It never carries exception messages,
  tracebacks, process output or redaction placeholders, so local addresses and
  credentials cannot leak into a public event or its nested exceptions;
* a **local channel** receives the full :class:`pyproject_hooks.FailureRecord`,
  including the original exception object, traceback and captured
  ``stdout``/``stderr``, for on-site debugging.

Reporting never changes hook behaviour: the original exception is still raised
with its original type, and errors raised by either channel observer are
captured instead of masking the build failure.

.. autoclass:: pyproject_hooks.FailureReporter
   :members:
.. autoclass:: pyproject_hooks.BuildFailureEvent
   :members:
.. autoclass:: pyproject_hooks.FailureRecord
   :members:
.. autoclass:: pyproject_hooks.Stage
   :members:
.. autoclass:: pyproject_hooks.DiagnosticCode
   :members:
.. autofunction:: pyproject_hooks.scrub_sensitive
.. autofunction:: pyproject_hooks.contains_sensitive
