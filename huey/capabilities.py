"""Scoped capabilities for approved task chains.

A *capability* is a small, serializable approval credential that authorizes a
specific successor step inside a particular work chain. Unlike a global
permission it is carried inside the task message itself, so it survives
serialization, storage round-trips and worker restarts, and it can never be
picked up by a task that was enqueued independently (even when that task wraps
the same Python function and therefore has the same registry identifier).

The boundary is enforced by :class:`huey.api.Huey` just before a task function
runs: a step that declares a required capability (via the
``required_capability`` task setting or
:meth:`huey.api.Huey.require_capability`) only executes when the deserialized
task message carries a matching :class:`Capability`.

Capabilities may be attached explicitly to a successor task with
:meth:`huey.api.Task.grant`, registered for a successor when the chain head is
submitted with ``Huey.enqueue(head, capabilities=[...])``, or registered on the
head message with an explicit ``target``; while the head executes the matching
grants are handed to successor tasks it enqueues.
"""

import contextlib
import contextvars
from collections import namedtuple


# A capability credential. All fields are optional except that ``action`` is
# the permission being exercised and ``target``, when set, binds the grant to a
# single registry task identifier (``module.TaskName`` or an explicit
# ``name=``). ``chain`` is an optional chain/instance label used for audit and
# for keeping parallel chains apart.
Capability = namedtuple(
    'Capability',
    ('action', 'target', 'chain', 'token', 'granted_by'))
Capability.__new__.__defaults__ = (None,) * len(Capability._fields)


def make_capability(action=None, target=None, chain=None, token=None,
                    granted_by=None):
    """Create a :class:`Capability`, tolerating positional shorthand."""
    if isinstance(action, Capability):
        return action
    if isinstance(action, dict):
        return coerce_capability(action)
    return Capability(action=action, target=target, chain=chain, token=token,
                       granted_by=granted_by)


def coerce_capability(value):
    """Normalize a capability supplied as a Capability, dict or tuple."""
    if isinstance(value, Capability):
        return value
    if isinstance(value, dict):
        return Capability(
            action=value.get('action'),
            target=value.get('target'),
            chain=value.get('chain'),
            token=value.get('token') or value.get('approval_id'),
            granted_by=value.get('granted_by') or value.get('approver'))
    if isinstance(value, (tuple, list)):
        return Capability._make(value)
    raise TypeError('Unsupported capability descriptor: %r' % (value,))


def coerce_capabilities(values):
    if values is None:
        return ()
    if isinstance(values, (Capability, dict, tuple)):
        values = (values,)
    return tuple(coerce_capability(value) for value in values)


def capability_matches(capability, required_action, task_name):
    """Return whether ``capability`` authorizes the step identified by
    ``task_name`` exercising ``required_action``.

    A grant without an ``action`` acts as a wildcard for the targeted step; a
    grant without a ``target`` is considered bound to the message it rides on.
    """
    if capability.action is not None and capability.action != required_action:
        return False
    if capability.target is not None and capability.target != task_name:
        return False
    return True


# The capability bag of the chain boundary currently executing in this
# context. It is populated by Huey around task execution and consumed while
# successor tasks are enqueued from inside the running task.
_active_capabilities = contextvars.ContextVar(
    'huey_active_capabilities', default=())


@contextlib.contextmanager
def capability_boundary(capabilities):
    """Activate ``capabilities`` as the active chain boundary for the block."""
    token = _active_capabilities.set(tuple(capabilities or ()))
    try:
        yield
    finally:
        _active_capabilities.reset(token)


def active_capabilities():
    return _active_capabilities.get()
