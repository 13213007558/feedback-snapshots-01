class HueyException(Exception): pass
class ConfigurationError(HueyException): pass
class TaskLockedException(HueyException): pass
class ResultTimeout(HueyException): pass
class TaskTimeout(HueyException): pass


class CapabilityDenied(HueyException):
    """A task step was executed without a matching chain capability.

    Raised by the Huey execution boundary before the task function runs when
    the step declares a required capability and the deserialized task message
    does not carry an approval that matches both the action and the explicit
    successor identity. The denial is terminal: it is never retried, because
    retrying cannot create an approval that was not registered for the chain.
    """
    def __init__(self, action, task_name, reason=None, capability=None,
                 capabilities=()):
        self.action = action
        self.task_name = task_name
        self.capability = capability
        self.capabilities = tuple(capabilities or ())
        self.reason = reason or 'no matching capability in the chain boundary'
        available = ', '.join(
            '%s(target=%s, chain=%s)' % (
                cap.action or '*', cap.target or '*', cap.chain or '*')
            for cap in self.capabilities) or '<none>'
        msg = ('Capability %r required by task %s was denied: %s '
               '(carried capabilities: %s)'
               % (action, task_name, self.reason, available))
        super(CapabilityDenied, self).__init__(msg)

class RateLimitExceeded(HueyException):
    def __init__(self, key, delay, retry=True):
        self.key, self.delay, self.retry = key, delay, retry
        super(RateLimitExceeded, self).__init__(key, delay, retry)

    def __str__(self):
        if self.retry:
            return 'Rate limit exceeded on "%s", retry in %0.1fs' % (
                self.key, self.delay)
        return 'Rate limit exceeded on "%s"' % self.key

class CancelExecution(Exception):
    def __init__(self, msg=None, retry=None):
        self.retry = retry
        args = () if msg is None else (msg,)
        super(CancelExecution, self).__init__(*args)
class RetryTask(Exception):
    def __init__(self, msg=None, eta=None, delay=None, *args, **kwargs):
        self.eta, self.delay = eta, delay
        super(RetryTask, self).__init__(msg, *args, **kwargs)
class TaskException(Exception):
    def __init__(self, metadata=None, *args):
        self.metadata = metadata or {}
        super(TaskException, self).__init__(*args)

    def __str__(self):
        return self.metadata.get('error') or 'unknown error'


# Not failures while a retry is pending.
RETRYING_EXCEPTIONS = (RetryTask, RateLimitExceeded, TaskLockedException)
