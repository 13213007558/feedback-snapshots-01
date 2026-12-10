"""Acceptance checks for identity-bound, truncation-aware thread contexts.

Covers the scenario of feedback task 77761: one synthetic minidump has a
thread whose context is only partially stored while neighbouring threads are
healthy; both the synchronous (``MinidumpFile``) and asynchronous
(``AMinidumpFile``) entry points must return complete contexts bound to the
real ThreadId for healthy threads and a scoped report (original thread id +
file range) for the insufficient thread.  Interleaved reads of two dumps and
different table positions must never mix identities.
"""

import asyncio
import io
import os
import random
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from minidump.aminidumpfile import AMinidumpFile
from minidump.exceptions import MinidumpContextTruncatedException, MinidumpThreadContextError
from minidump.minidumpfile import MinidumpFile
from minidump.threadcontext import (
	STATUS_COMPLETE,
	STATUS_TRUNCATED,
	STATUS_UNSUPPORTED_ARCHITECTURE,
	resolve_thread_context_sync,
	resolve_thread_context_async,
)
from minidump.streams.ContextStream import CONTEXT, WOW64_CONTEXT
from tests.synthetic_minidump import (
	AMD64_CONTEXT_SIZE,
	WOW64_CONTEXT_SIZE,
	ThreadSpec,
	amd64_context,
	build_minidump,
	healthy_specs,
	scenario_specs,
	system_info_blob,
)

GPR_NAMES = [name for name, _ in [
	('Rax', 0), ('Rcx', 0), ('Rdx', 0), ('Rbx', 0), ('Rsp', 0), ('Rbp', 0),
	('Rsi', 0), ('Rdi', 0), ('R8', 0), ('R9', 0), ('R10', 0), ('R11', 0),
	('R12', 0), ('R13', 0), ('R14', 0), ('R15', 0), ('Rip', 0),
]]


def _assert_ground_truth(report, truth):
	assert report.ok, report.error
	ctx = report.context
	for name, expected in truth.items():
		assert getattr(ctx, name) == expected, (report.thread_id, name, hex(getattr(ctx, name)), hex(expected))


def _sync_statuses(mf):
	return [(r.thread_id, r.status) for r in mf.resolve_thread_contexts()]


def test_healthy_dump_sync_and_async_match_ground_truth(tmp_path):
	path = str(tmp_path / 'healthy.dmp')
	specs, truth = healthy_specs(0x51000)
	built = build_minidump(path, specs, truth=truth)

	mf = MinidumpFile.parse(path)
	sync_reports = {r.thread_id: r for r in mf.resolve_thread_contexts()}
	assert set(sync_reports) == set(truth)
	for tid, values in truth.items():
		_assert_ground_truth(sync_reports[tid], values)
		thread = next(t for t in mf.threads.threads if t.ThreadId == tid)
		assert thread.ContextObject is sync_reports[tid].context
		assert thread.ContextReport is sync_reports[tid]
		assert sync_reports[tid].file_range == built.thread_ranges[tid]

	amf = asyncio.run(AMinidumpFile.parse(path))
	async_reports = {r.thread_id: r for r in asyncio.run(amf.resolve_thread_contexts())}
	assert set(async_reports) == set(truth)
	for tid, values in truth.items():
		_assert_ground_truth(async_reports[tid], values)
		sync_ctx = sync_reports[tid].context
		async_ctx = async_reports[tid].context
		for name in GPR_NAMES:
			assert getattr(async_ctx, name) == getattr(sync_ctx, name)
		assert async_reports[tid].file_range == sync_reports[tid].file_range


@pytest.mark.parametrize('mode', ['file_eof', 'short_descriptor', 'huge_declared'])
def test_truncated_thread_is_reported_for_its_own_range(tmp_path, mode):
	path = str(tmp_path / 'bad.dmp')
	bad_tid = 505
	specs, truth = scenario_specs(0x91000, bad_tid=bad_tid, mode=mode)
	built = build_minidump(path, specs, truth=truth)

	mf = MinidumpFile.parse(path)
	reports = {r.thread_id: r for r in mf.resolve_thread_contexts()}

	bad = reports[bad_tid]
	assert bad.status == STATUS_TRUNCATED
	assert not bad.ok and bad.context is None
	assert bad.thread_id == bad_tid
	assert bad.rva == built.thread_rvas[bad_tid]
	assert bad.file_range == built.thread_ranges[bad_tid]
	assert bad.declared_size == built.thread_ranges[bad_tid][1] - built.thread_ranges[bad_tid][0]
	assert bad.error
	# The failure must be raisable as a scoped thread error.
	with pytest.raises(MinidumpThreadContextError) as excinfo:
		bad.raise_for_status()
	assert str(bad_tid) in str(excinfo.value)

	# Healthy neighbours stay complete with their own identity values.
	for tid in (404, 606):
		good = reports[tid]
		assert good.status == STATUS_COMPLETE
		_assert_ground_truth(good, truth[tid])
		thread = next(t for t in mf.threads.threads if t.ThreadId == tid)
		assert thread.ContextObject is not None
	# The bad thread itself has no fabricated context object.
	bad_thread = next(t for t in mf.threads.threads if t.ThreadId == bad_tid)
	assert bad_thread.ContextObject is None
	assert bad_thread.ContextReport is bad


def test_sync_and_async_classify_bad_dump_identically(tmp_path):
	path = str(tmp_path / 'bad.dmp')
	bad_tid = 505
	specs, truth = scenario_specs(0x92000, bad_tid=bad_tid, mode='file_eof')
	build_minidump(path, specs, truth=truth)

	mf = MinidumpFile.parse(path)
	sync_reports = mf.resolve_thread_contexts()
	amf = asyncio.run(AMinidumpFile.parse(path))
	async_reports = asyncio.run(amf.resolve_thread_contexts())

	assert [(r.thread_id, r.status) for r in sync_reports] == \
		   [(r.thread_id, r.status) for r in async_reports]
	sync_bad = next(r for r in sync_reports if r.thread_id == bad_tid)
	async_bad = next(r for r in async_reports if r.thread_id == bad_tid)
	assert async_bad.status == sync_bad.status == STATUS_TRUNCATED
	assert async_bad.reason == sync_bad.reason
	assert async_bad.rva == sync_bad.rva
	assert async_bad.declared_size == sync_bad.declared_size
	assert async_bad.available_size == sync_bad.available_size
	for tid in (404, 606):
		s = next(r for r in sync_reports if r.thread_id == tid).context
		a = next(r for r in async_reports if r.thread_id == tid).context
		for name in GPR_NAMES:
			assert getattr(a, name) == getattr(s, name) == truth[tid][name]


def test_bytes_and_buffer_entrypoints_match_file(tmp_path):
	path = str(tmp_path / 'bad.dmp')
	specs, truth = scenario_specs(0x93000, mode='short_descriptor')
	build_minidump(path, specs, truth=truth)
	data = open(path, 'rb').read()
	expected = [(404, 'complete'), (606, 'complete'), (505, 'truncated')]

	mf_bytes = MinidumpFile.parse_bytes(data)
	assert _sync_statuses(mf_bytes) == expected
	mf_buff = MinidumpFile.parse_buff(io.BytesIO(data))
	assert _sync_statuses(mf_buff) == expected

	amf_bytes = asyncio.run(AMinidumpFile.parse_bytes(data))
	assert [(t.ThreadId, t.ContextReport.status) for t in amf_bytes.threads.threads] == expected
	amf_buff = asyncio.run(AMinidumpFile.parse_buff(io.BytesIO(data)))
	assert [(t.ThreadId, t.ContextReport.status) for t in amf_buff.threads.threads] == expected

	# Direct lazy lookup by id works on both entry points.
	assert mf_bytes.get_thread_context(505).status == STATUS_TRUNCATED
	assert asyncio.run(amf_bytes.get_thread_context(404)).ok
	with pytest.raises(KeyError):
		mf_bytes.get_thread_context(999999)


def test_interleaved_reads_of_two_dumps_keep_identities(tmp_path):
	path_a = str(tmp_path / 'a_healthy.dmp')
	path_b = str(tmp_path / 'b_bad.dmp')
	specs_a, truth_a = healthy_specs(0x5A000, tids=(101, 202))
	build_minidump(path_a, specs_a, truth=truth_a)
	specs_b, truth_b = scenario_specs(0xB0000, bad_tid=505, mode='file_eof',
									 healthy_tids=(404, 606))
	built_b = build_minidump(path_b, specs_b, truth=truth_b)

	mf_a = MinidumpFile.parse(path_a)
	mf_b = MinidumpFile.parse(path_b)
	amf_a = asyncio.run(AMinidumpFile.parse(path_a))
	amf_b = asyncio.run(AMinidumpFile.parse(path_b))

	threads_a = list(mf_a.threads.threads)
	threads_b = list(mf_b.threads.threads)
	athreads_a = list(amf_a.threads.threads)
	athreads_b = list(amf_b.threads.threads)

	# Deterministic round-robin interleaving of fresh sync resolutions across
	# the two dumps: every call seeks its own thread's advertised range.
	random.seed(77761)
	for round_index in range(60):
		schedule = [('A', t) for t in threads_a] + [('B', t) for t in threads_b]
		random.shuffle(schedule)
		for dump_name, thread in schedule:
			mf = mf_a if dump_name == 'A' else mf_b
			truth = truth_a if dump_name == 'A' else truth_b
			report = resolve_thread_context_sync(thread, mf.sysinfo, mf.file_handle)
			tid = thread.ThreadId
			if tid == 505:
				assert report.status == STATUS_TRUNCATED
				assert report.file_range == built_b.thread_ranges[505]
			else:
				assert report.ok
				for name, value in truth[tid].items():
					assert getattr(report.context, name) == value

	# Async interleaving via gather over both dumps and all threads.
	async def async_round():
		coroutines = []
		plan = [(amf_a, t, truth_a) for t in athreads_a] + \
			   [(amf_b, t, truth_b) for t in athreads_b]
		random.shuffle(plan)
		for amf, thread, truth in plan:
			coroutines.append(resolve_thread_context_async(thread, amf.sysinfo, amf.file_handle))
		return await asyncio.gather(*coroutines)

	for _ in range(20):
		reports = asyncio.run(async_round())
		by_tid = {r.thread_id: r for r in reports}
		assert by_tid[505].status == STATUS_TRUNCATED
		for tid, values in {**truth_a, **{k: v for k, v in truth_b.items() if k != 505}}.items():
			report = by_tid[tid]
			assert report.ok, (tid, report.error)
			for name, value in values.items():
				assert getattr(report.context, name) == value

	# Threaded interleaving: each worker owns its own parser instances so the
	# shared OS handle is never used concurrently; alternating dump access must
	# still never cross-contaminate records.
	def worker(worker_index):
		local_a = MinidumpFile.parse(path_a)
		local_b = MinidumpFile.parse(path_b)
		for _ in range(25):
			if (worker_index + _) % 2 == 0:
				thread = random.choice(local_a.threads.threads)
				report = resolve_thread_context_sync(thread, local_a.sysinfo, local_a.file_handle)
				assert report.ok
				_assert_ground_truth(report, truth_a[thread.ThreadId])
			else:
				thread = random.choice(local_b.threads.threads)
				report = resolve_thread_context_sync(thread, local_b.sysinfo, local_b.file_handle)
				if thread.ThreadId == 505:
					assert report.status == STATUS_TRUNCATED
				else:
					_assert_ground_truth(report, truth_b[thread.ThreadId])

	with ThreadPoolExecutor(max_workers=4) as pool:
		list(pool.map(worker, range(4)))


@pytest.mark.parametrize('bad_position', [0, 1, 2])
def test_bad_thread_identity_holds_regardless_of_table_position(tmp_path, bad_position):
	# The bad record honestly advertises its stored (half) length, so its range
	# is self-contained at every table position and neighbours stay intact.
	path = str(tmp_path / 'position.dmp')
	healthy_specs_list, truth = healthy_specs(0x70000, tids=(11, 22))
	bad_blob, bad_truth = amd64_context(99, 0x70000)
	truth[99] = bad_truth
	half = AMD64_CONTEXT_SIZE // 2
	bad_spec = ThreadSpec(tid=99, context=bad_blob[:half], declared_size=half)
	ordered = list(healthy_specs_list)
	ordered.insert(bad_position, bad_spec)
	built = build_minidump(path, ordered, truth=truth)

	mf = MinidumpFile.parse(path)
	reports = {r.thread_id: r for r in mf.resolve_thread_contexts()}
	assert reports[99].status == STATUS_TRUNCATED
	assert reports[99].thread_id == 99
	assert reports[99].file_range == built.thread_ranges[99]
	for tid in (11, 22):
		assert reports[tid].ok
		_assert_ground_truth(reports[tid], truth[tid])

	amf = asyncio.run(AMinidumpFile.parse(path))
	areports = {r.thread_id: r for r in asyncio.run(amf.resolve_thread_contexts())}
	assert areports[99].status == STATUS_TRUNCATED
	assert areports[99].rva == reports[99].rva
	assert areports[11].ok and areports[22].ok


def test_fixed_stride_half_slot_does_not_borrow_neighbour_identity(tmp_path):
	# Context slots are laid out at full stride; the bad slot only has a half
	# prefix followed by zero padding (its descriptor still says full size).
	# The structurally parseable prefix keeps the bad thread's own GPR
	# identity; the neighbouring healthy slot must remain independently exact.
	path = str(tmp_path / 'stride.dmp')
	specs, truth = scenario_specs(0x71000, bad_tid=99, mode='fixed_stride',
								  healthy_tids=(11, 22))
	build_minidump(path, specs, truth=truth)

	mf = MinidumpFile.parse(path)
	reports = {r.thread_id: r for r in mf.resolve_thread_contexts()}
	bad = reports[99]
	assert bad.ok
	assert bad.context.Rip == truth[99]['Rip']
	for tid in (11, 22):
		_assert_ground_truth(reports[tid], truth[tid])

	# Interleaving a fresh resolution of the stride dump with a healthy dump
	# never lets the bad slot pick up the neighbour's marker values.
	healthy_path = str(tmp_path / 'stride_healthy.dmp')
	hspecs, htruth = healthy_specs(0x72000, tids=(31, 32))
	build_minidump(healthy_path, hspecs, truth=htruth)
	hmf = MinidumpFile.parse(healthy_path)
	for _ in range(10):
		for thread in mf.threads.threads:
			report = resolve_thread_context_sync(thread, mf.sysinfo, mf.file_handle)
			if thread.ThreadId == 99:
				assert report.context.Rip == truth[99]['Rip']
			else:
				_assert_ground_truth(report, truth[thread.ThreadId])
		for thread in hmf.threads.threads:
			report = resolve_thread_context_sync(thread, hmf.sysinfo, hmf.file_handle)
			_assert_ground_truth(report, htruth[thread.ThreadId])


def test_direct_context_parser_strict_on_short_reads():
	full, _ = amd64_context(1, 0x10000)
	assert CONTEXT.parse(io.BytesIO(full)).Rip == 0x10000 + 1 * 0x1000 + 16 * 0x1000
	for truncated in (full[:AMD64_CONTEXT_SIZE // 2], full[:256], b''):
		with pytest.raises(MinidumpContextTruncatedException) as excinfo:
			CONTEXT.parse(io.BytesIO(truncated))
		assert excinfo.value.requested == AMD64_CONTEXT_SIZE
		assert excinfo.value.received == len(truncated)

	wow, values = None, None
	from tests.synthetic_minidump import wow64_context
	wow_full, wow_truth = wow64_context(7, 0x20000)
	assert WOW64_CONTEXT.parse(io.BytesIO(wow_full)).Eip == wow_truth['Eip']
	with pytest.raises(MinidumpContextTruncatedException):
		WOW64_CONTEXT.parse(io.BytesIO(wow_full[:WOW64_CONTEXT_SIZE // 2]))


def test_wow64_architecture_sync_and_async(tmp_path):
	from tests.synthetic_minidump import INTEL_ARCH, WOW64_CONTEXT_SIZE, wow64_context

	path = str(tmp_path / 'wow64.dmp')
	specs, truth = healthy_specs(0x61000, tids=(7, 8), arch=INTEL_ARCH)
	build_minidump(path, specs, arch=INTEL_ARCH, truth=truth)

	mf = MinidumpFile.parse(path)
	reports = {r.thread_id: r for r in mf.resolve_thread_contexts()}
	for tid, values in truth.items():
		assert reports[tid].status == STATUS_COMPLETE
		_assert_ground_truth(reports[tid], values)
		assert len(reports[tid].context.ExtendedRegisters) == 512

	# A half WOW64 context is reported against its own thread/range.
	bad_path = str(tmp_path / 'wow64_bad.dmp')
	bad_blob, bad_truth = wow64_context(9, 0x61000)
	bad_spec = ThreadSpec(tid=9, context=bad_blob[:WOW64_CONTEXT_SIZE // 2])
	build_minidump(bad_path, [ThreadSpec(tid=7, context=specs[0].context), bad_spec],
				   arch=INTEL_ARCH, truth={7: truth[7], 9: bad_truth})
	bad_mf = MinidumpFile.parse(bad_path)
	bad_report = bad_mf.get_thread_context(9)
	assert bad_report.status == STATUS_TRUNCATED
	assert bad_report.needed_size == WOW64_CONTEXT_SIZE
	amf = asyncio.run(AMinidumpFile.parse(bad_path))
	assert asyncio.run(amf.get_thread_context(9)).status == STATUS_TRUNCATED


def test_parse_external_file_handle_binds_reports(tmp_path):
	path = str(tmp_path / 'external.dmp')
	specs, truth = scenario_specs(0x94000, bad_tid=505, mode='file_eof')
	built = build_minidump(path, specs, truth=truth)

	with open(path, 'rb') as handle:
		mf = MinidumpFile.parse_external(handle, filename=path)
		reports = {r.thread_id: r for r in mf.resolve_thread_contexts()}
		assert reports[505].status == STATUS_TRUNCATED
		assert reports[505].file_range == built.thread_ranges[505]
		for tid in (404, 606):
			_assert_ground_truth(reports[tid], truth[tid])

	async def run_async_external():
		class AsyncFileHandle:
			def __init__(self, raw):
				self.raw = raw

			async def read(self, size=-1):
				return self.raw.read(size)

			async def seek(self, offset, whence=0):
				return self.raw.seek(offset, whence)

			def tell(self):
				return self.raw.tell()

		with open(path, 'rb') as raw:
			amf = await AMinidumpFile.parse_external(AsyncFileHandle(raw), filename=path)
			return {r.thread_id: r for r in await amf.resolve_thread_contexts()}

	areports = asyncio.run(run_async_external())
	assert areports[505].status == STATUS_TRUNCATED
	assert areports[404].ok and areports[606].ok


def test_unsupported_architecture_is_reported_not_crashed(tmp_path):
	path = str(tmp_path / 'arm64.dmp')
	arch = 12  # PROCESSOR_ARCHITECTURE.AARCH64
	specs, truth = healthy_specs(0x80000, tids=(77,), arch=9)
	built = build_minidump(path, specs, arch=9, truth=truth)
	# The SystemInfo stream is the first placed data blob at RVA 64; patch the
	# ProcessorArchitecture word to AARCH64 (same 48 byte non-INTEL layout).
	import struct
	with open(path, 'r+b') as handle:
		handle.seek(64)
		handle.write(struct.pack('<H', arch))

	mf = MinidumpFile.parse(path)
	report = mf.get_thread_context(77)
	assert report.status == STATUS_UNSUPPORTED_ARCHITECTURE
	assert report.thread_id == 77
	assert report.rva == built.thread_rvas[77]
	amf = asyncio.run(AMinidumpFile.parse(path))
	areport = asyncio.run(amf.get_thread_context(77))
	assert areport.status == STATUS_UNSUPPORTED_ARCHITECTURE
