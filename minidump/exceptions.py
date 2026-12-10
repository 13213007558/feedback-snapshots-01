
class MinidumpException(Exception):
	"""Generic Exception from minidump module"""
	pass

class MinidumpHeaderSignatureMismatchException(Exception):
	"""Header signature was not correct"""
	pass

class MinidumpHeaderFlagsException(Exception):
	"""Header flags value was not correct"""
	pass

class MinidumpContextTruncatedException(MinidumpException):
	"""A thread context record does not contain enough bytes for its structure.

	``requested`` is the number of bytes the parser needed and ``received`` is
	the number of bytes actually available from the record's read range.  The
	thread identity and the file range are attached by the thread-context
	resolution layer so a short read can never be attributed to another thread.
	"""

	def __init__(self, requested=None, received=None, message=None):
		self.requested = requested
		self.received = received
		if message is None:
			message = 'Thread context is truncated: requested %s bytes, received %s' % (requested, received)
		super().__init__(message)


class MinidumpThreadContextError(MinidumpException):
	"""Base class for a thread context that cannot be resolved to a complete context."""

	def __init__(self, thread_id, message, rva=None, declared_size=None, available_size=None):
		self.thread_id = thread_id
		self.rva = rva
		self.declared_size = declared_size
		self.available_size = available_size
		location = ''
		if rva is not None and declared_size is not None:
			location = ' (thread=%s, file range=0x%x..0x%x, declared=%d bytes, available=%s)' % (
				thread_id, rva, rva + declared_size, declared_size, available_size
			)
		super().__init__(('%s%s' % (message, location)))
