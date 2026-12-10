#!/usr/bin/env python3
#
# Identity-bound resolution of per-thread CONTEXT records.
#
# A minidump keeps the thread table entries (MINIDUMP_THREAD, including the
# ThreadId and the ThreadContext location descriptor) and the context bytes
# themselves in disjoint file ranges.  The resolution layer below reads the
# exact range advertised by each thread's own location descriptor, parses
# that private bounded buffer, and reports the outcome together with the real
# thread identity and file range.  A truncated or otherwise unusable context
# is reported for its own thread only; it is never attached to another thread
# and never leaks bytes from a neighbouring range or another dump.
#

import io
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from minidump.exceptions import MinidumpContextTruncatedException
from minidump.streams.ContextStream import (
	CONTEXT_AMD64_SIZE,
	CONTEXT_WOW64_SIZE,
	CONTEXT,
	WOW64_CONTEXT,
)
from minidump.streams.SystemInfoStream import PROCESSOR_ARCHITECTURE


STATUS_COMPLETE = 'complete'
STATUS_TRUNCATED = 'truncated'
STATUS_INVALID_LOCATION = 'invalid_location'
STATUS_UNSUPPORTED_ARCHITECTURE = 'unsupported_architecture'
STATUS_PARSE_ERROR = 'parse_error'

# Architectures for which this library implements a full CONTEXT layout.
_SUPPORTED_ARCHITECTURES = (
	PROCESSOR_ARCHITECTURE.AMD64,
	PROCESSOR_ARCHITECTURE.INTEL,
)

_CONTEXT_SIZE_BY_ARCH = {
	PROCESSOR_ARCHITECTURE.AMD64: CONTEXT_AMD64_SIZE,
	PROCESSOR_ARCHITECTURE.INTEL: CONTEXT_WOW64_SIZE,
}

# Reads are issued in small bounded chunks so a malformed location that
# advertises a huge DataSize cannot trigger a huge allocation before the
# short-read/truncation path is reached.
_READ_CHUNK = 64 * 1024


@dataclass
class ThreadContextReport:
	"""Result of resolving one thread's context.

	``status`` is ``complete`` only when a full context object is available and
	its ``context`` attribute holds the parsed ``CONTEXT``/``WOW64_CONTEXT``.
	For every other status ``context`` is ``None`` and the failure is fully
	described by ``thread_id`` plus the thread's own file range
	(``rva`` .. ``rva + declared_size``).
	"""

	thread_id: int
	status: str
	architecture: Optional[int] = None
	architecture_name: Optional[str] = None
	rva: Optional[int] = None
	declared_size: Optional[int] = None
	available_size: Optional[int] = None
	needed_size: Optional[int] = None
	reason: Optional[str] = None
	error: Optional[str] = None
	context: Any = field(default=None, repr=False, compare=False)

	@property
	def ok(self) -> bool:
		return self.status == STATUS_COMPLETE

	@property
	def complete(self) -> bool:
		return self.status == STATUS_COMPLETE

	@property
	def file_range(self) -> Optional[Tuple[int, int]]:
		"""The half-open file byte range advertised by the thread's descriptor."""
		if self.rva is None or self.declared_size is None:
			return None
		return (self.rva, self.rva + self.declared_size)

	def to_dict(self, include_context: bool = False) -> Dict[str, Any]:
		data = {
			'thread_id': self.thread_id,
			'status': self.status,
			'ok': self.ok,
			'architecture': self.architecture,
			'architecture_name': self.architecture_name,
			'rva': self.rva,
			'file_range': list(self.file_range) if self.file_range is not None else None,
			'declared_size': self.declared_size,
			'available_size': self.available_size,
			'needed_size': self.needed_size,
			'reason': self.reason,
			'error': self.error,
		}
		if include_context:
			data['context'] = self.context
		return data

	def raise_for_status(self):
		if self.ok:
			return self.context
		from minidump.exceptions import MinidumpThreadContextError
		raise MinidumpThreadContextError(
			self.thread_id,
			'Could not resolve complete thread context: %s (%s)' % (self.status, self.reason),
			rva=self.rva,
			declared_size=self.declared_size,
			available_size=self.available_size,
		)


def _architecture_info(sysinfo):
	if sysinfo is None or getattr(sysinfo, 'ProcessorArchitecture', None) is None:
		return None, None
	arch = sysinfo.ProcessorArchitecture
	if isinstance(arch, PROCESSOR_ARCHITECTURE):
		return arch, arch.name
	try:
		arch_enum = PROCESSOR_ARCHITECTURE(int(arch))
		return arch_enum, arch_enum.name
	except (ValueError, TypeError):
		return arch, getattr(arch, 'name', str(arch))


def _valid_location(rva, data_size):
	return (
		isinstance(rva, int) and not isinstance(rva, bool) and rva >= 0
		and isinstance(data_size, int) and not isinstance(data_size, bool) and data_size > 0
	)


def read_range_sync(file_handle, rva: int, size: int) -> bytes:
	"""Read exactly ``size`` bytes at absolute file offset ``rva`` (sync).

	The handle is seeked to the range start for every call, so resolution of
	one thread never depends on the position left by another thread or dump.
	Reads are issued in bounded chunks and a short read at EOF is reported as
	a :class:`MinidumpContextTruncatedException` instead of being zero-filled.
	"""
	file_handle.seek(rva, os.SEEK_SET)
	chunks: List[bytes] = []
	remaining = size
	while remaining > 0:
		chunk_size = min(_READ_CHUNK, remaining)
		chunk = file_handle.read(chunk_size)
		if chunk is None:
			chunk = b''
		if not isinstance(chunk, (bytes, bytearray, memoryview)):
			raise TypeError('file handle read returned unsupported type %r' % type(chunk))
		if len(chunk) == 0:
			break
		chunks.append(bytes(chunk))
		remaining -= len(chunk)
	data = b''.join(chunks)
	if len(data) != size:
		raise MinidumpContextTruncatedException(requested=size, received=len(data))
	return data


async def read_range_async(file_handle, rva: int, size: int) -> bytes:
	"""Async counterpart of :func:`read_range_sync`."""
	await file_handle.seek(rva, os.SEEK_SET)
	chunks: List[bytes] = []
	remaining = size
	while remaining > 0:
		chunk_size = min(_READ_CHUNK, remaining)
		chunk = await file_handle.read(chunk_size)
		if chunk is None:
			chunk = b''
		if not isinstance(chunk, (bytes, bytearray, memoryview)):
			raise TypeError('file handle read returned unsupported type %r' % type(chunk))
		if len(chunk) == 0:
			break
		chunks.append(bytes(chunk))
		remaining -= len(chunk)
	data = b''.join(chunks)
	if len(data) != size:
		raise MinidumpContextTruncatedException(requested=size, received=len(data))
	return data


def parse_context_blob(blob: bytes, architecture: PROCESSOR_ARCHITECTURE):
	"""Parse a bounded context blob for the given architecture."""
	if architecture == PROCESSOR_ARCHITECTURE.AMD64:
		return CONTEXT.parse(io.BytesIO(blob))
	if architecture == PROCESSOR_ARCHITECTURE.INTEL:
		return WOW64_CONTEXT.parse(io.BytesIO(blob))
	raise ValueError('Unsupported processor architecture for thread context: %r' % (architecture,))


def _failure_report(thread_id, status, arch_value, arch_name, loc, reason, message,
					available_size=None, needed_size=None):
	rva = getattr(loc, 'Rva', None)
	declared = getattr(loc, 'DataSize', None)
	return ThreadContextReport(
		thread_id=thread_id,
		status=status,
		architecture=getattr(arch_value, 'value', arch_value),
		architecture_name=arch_name,
		rva=rva,
		declared_size=declared,
		available_size=available_size,
		needed_size=needed_size,
		reason=reason,
		error=message,
	)


def resolve_thread_context_sync(thread, sysinfo, file_handle) -> ThreadContextReport:
	"""Resolve one thread's context using a synchronous file-like handle."""
	thread_id = getattr(thread, 'ThreadId', None)
	location = getattr(thread, 'ThreadContext', None)
	arch, arch_name = _architecture_info(sysinfo)

	if location is None:
		return _failure_report(thread_id, STATUS_INVALID_LOCATION, arch, arch_name, None,
							  'missing_thread_context_location',
							  'Thread entry has no ThreadContext location descriptor')

	rva, declared_size = location.Rva, location.DataSize
	if not _valid_location(rva, declared_size):
		return _failure_report(thread_id, STATUS_INVALID_LOCATION, arch, arch_name, location,
							  'invalid_location',
							  'ThreadContext location is invalid: rva=%r data_size=%r' % (rva, declared_size))

	if arch not in _SUPPORTED_ARCHITECTURES:
		return _failure_report(thread_id, STATUS_UNSUPPORTED_ARCHITECTURE, arch, arch_name, location,
							  'unsupported_architecture',
							  'Thread context parsing is not implemented for architecture %s' % (arch_name,),
							  available_size=declared_size,
							  needed_size=_CONTEXT_SIZE_BY_ARCH.get(arch))

	canonical_size = _CONTEXT_SIZE_BY_ARCH[arch]
	# The structured context only needs the canonical size; never pull a
	# descriptor-advertised oversized range into memory.
	read_size = min(declared_size, canonical_size)
	try:
		blob = read_range_sync(file_handle, rva, read_size)
	except MinidumpContextTruncatedException as exc:
		return _failure_report(
			thread_id, STATUS_TRUNCATED, arch, arch_name, location,
			'file_range_short_read',
			str(exc), available_size=exc.received, needed_size=declared_size)
	except OSError as exc:
		return _failure_report(
			thread_id, STATUS_INVALID_LOCATION, arch, arch_name, location,
			'range_read_failed', str(exc), available_size=None, needed_size=declared_size)

	try:
		context = parse_context_blob(blob, arch)
	except MinidumpContextTruncatedException as exc:
		return _failure_report(
			thread_id, STATUS_TRUNCATED, arch, arch_name, location,
			'context_structure_truncated', str(exc),
			available_size=len(blob), needed_size=exc.requested or canonical_size)
	except Exception as exc:  # a single malformed context must not take down the thread list
		return _failure_report(
			thread_id, STATUS_PARSE_ERROR, arch, arch_name, location,
			'context_parse_failed', '%s: %s' % (type(exc).__name__, exc),
			available_size=len(blob), needed_size=canonical_size)

	return ThreadContextReport(
		thread_id=thread_id,
		status=STATUS_COMPLETE,
		architecture=arch.value,
		architecture_name=arch_name,
		rva=rva,
		declared_size=declared_size,
		available_size=len(blob),
		needed_size=canonical_size,
		reason=None,
		error=None,
		context=context,
	)


async def resolve_thread_context_async(thread, sysinfo, file_handle) -> ThreadContextReport:
	"""Async counterpart of :func:`resolve_thread_context_sync`."""
	thread_id = getattr(thread, 'ThreadId', None)
	location = getattr(thread, 'ThreadContext', None)
	arch, arch_name = _architecture_info(sysinfo)

	if location is None:
		return _failure_report(thread_id, STATUS_INVALID_LOCATION, arch, arch_name, None,
							  'missing_thread_context_location',
							  'Thread entry has no ThreadContext location descriptor')

	rva, declared_size = location.Rva, location.DataSize
	if not _valid_location(rva, declared_size):
		return _failure_report(thread_id, STATUS_INVALID_LOCATION, arch, arch_name, location,
							  'invalid_location',
							  'ThreadContext location is invalid: rva=%r data_size=%r' % (rva, declared_size))

	if arch not in _SUPPORTED_ARCHITECTURES:
		return _failure_report(thread_id, STATUS_UNSUPPORTED_ARCHITECTURE, arch, arch_name, location,
							  'unsupported_architecture',
							  'Thread context parsing is not implemented for architecture %s' % (arch_name,),
							  available_size=declared_size,
							  needed_size=_CONTEXT_SIZE_BY_ARCH.get(arch))

	canonical_size = _CONTEXT_SIZE_BY_ARCH[arch]
	read_size = min(declared_size, canonical_size)
	try:
		blob = await read_range_async(file_handle, rva, read_size)
	except MinidumpContextTruncatedException as exc:
		return _failure_report(
			thread_id, STATUS_TRUNCATED, arch, arch_name, location,
			'file_range_short_read',
			str(exc), available_size=exc.received, needed_size=declared_size)
	except OSError as exc:
		return _failure_report(
			thread_id, STATUS_INVALID_LOCATION, arch, arch_name, location,
			'range_read_failed', str(exc), available_size=None, needed_size=declared_size)

	try:
		context = parse_context_blob(blob, arch)
	except MinidumpContextTruncatedException as exc:
		return _failure_report(
			thread_id, STATUS_TRUNCATED, arch, arch_name, location,
			'context_structure_truncated', str(exc),
			available_size=len(blob), needed_size=exc.requested or canonical_size)
	except Exception as exc:
		return _failure_report(
			thread_id, STATUS_PARSE_ERROR, arch, arch_name, location,
			'context_parse_failed', '%s: %s' % (type(exc).__name__, exc),
			available_size=len(blob), needed_size=canonical_size)

	return ThreadContextReport(
		thread_id=thread_id,
		status=STATUS_COMPLETE,
		architecture=arch.value,
		architecture_name=arch_name,
		rva=rva,
		declared_size=declared_size,
		available_size=len(blob),
		needed_size=canonical_size,
		reason=None,
		error=None,
		context=context,
	)


def attach_reports(threads, reports: List[ThreadContextReport]) -> List[ThreadContextReport]:
	"""Attach each report (and its context, when complete) to its own thread."""
	for thread, report in zip(threads, reports):
		thread.ContextReport = report
		thread.ContextObject = report.context
	return reports


def resolve_all_thread_contexts_sync(minidump_file) -> List[ThreadContextReport]:
	threads = minidump_file.threads.threads if minidump_file.threads is not None else []
	reports = [
		resolve_thread_context_sync(thread, minidump_file.sysinfo, minidump_file.file_handle)
		for thread in threads
	]
	attach_reports(threads, reports)
	minidump_file._thread_context_reports = reports
	return reports


async def resolve_all_thread_contexts_async(aminidump_file) -> List[ThreadContextReport]:
	threads = aminidump_file.threads.threads if aminidump_file.threads is not None else []
	reports = []
	for thread in threads:
		reports.append(await resolve_thread_context_async(
			thread, aminidump_file.sysinfo, aminidump_file.file_handle))
	attach_reports(threads, reports)
	aminidump_file._thread_context_reports = reports
	return reports


def find_report(reports: List[ThreadContextReport], thread_id: int) -> Optional[ThreadContextReport]:
	for report in reports:
		if report.thread_id == thread_id:
			return report
	return None
