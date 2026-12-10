"""
Tiny synthetic minidump builder used by the module catalog tests.

It hand-encodes just enough of the on-disk format (header, stream directory,
SystemInfo, ModuleList and an optional MemoryList) to be parsed by the
library, including deliberately damaged module name references.
"""
import io
import struct

from minidump.constants import MINIDUMP_STREAM_TYPE
from minidump.streams.SystemInfoStream import PROCESSOR_ARCHITECTURE, PRODUCT_TYPE, PLATFORM_ID


def _u16(v):
	return struct.pack('<H', v)


def _u32(v):
	return struct.pack('<I', v)


def _u64(v):
	return struct.pack('<Q', v)


def _utf16_rva_payload(text):
	raw = text.encode('utf-16-le')
	return _u32(len(raw)) + raw


def build_system_info(arch = PROCESSOR_ARCHITECTURE.AMD64):
	buff = io.BytesIO()
	buff.write(_u16(arch.value))      # ProcessorArchitecture
	buff.write(_u16(9))               # ProcessorLevel
	buff.write(_u16(0x8664))          # ProcessorRevision
	buff.write(bytes([1]))            # NumberOfProcessors
	buff.write(bytes([PRODUCT_TYPE.VER_NT_WORKSTATION.value]))
	buff.write(_u32(10))              # MajorVersion
	buff.write(_u32(0))               # MinorVersion
	buff.write(_u32(19045))           # BuildNumber
	buff.write(_u32(PLATFORM_ID.VER_PLATFORM_WIN32_NT.value))
	buff.write(_u32(0))               # CSDVersionRva
	buff.write(_u16(0))               # SuiteMask
	buff.write(_u16(0))               # Reserved2
	if arch == PROCESSOR_ARCHITECTURE.INTEL:
		buff.write(b'\x00' * 16)      # VendorId(3) + Version/Feature/AMDExt
	else:
		buff.write(b'\x00' * 16)      # ProcessorFeatures(2)
	return buff.getvalue()


def build_module_record(base, size, name_rva, timestamp = 0x11223344):
	buff = io.BytesIO()
	buff.write(_u64(base))            # BaseOfImage
	buff.write(_u32(size))            # SizeOfImage
	buff.write(_u32(0))               # CheckSum
	buff.write(_u32(timestamp))       # TimeDateStamp
	buff.write(_u32(name_rva))        # ModuleNameRva
	buff.write(b'\x00' * (13 * 4))    # VS_FIXEDFILEINFO
	buff.write(_u32(0) + _u32(0))     # CvRecord location descriptor
	buff.write(_u32(0) + _u32(0))     # MiscRecord location descriptor
	buff.write(_u64(0))               # Reserved0
	buff.write(_u64(0))               # Reserved1
	assert buff.tell() == 108
	return buff.getvalue()


def build_module_list(records):
	buff = io.BytesIO()
	buff.write(_u32(len(records)))
	for record in records:
		buff.write(record)
	return buff.getvalue()


def build_memory_descriptor(va, size, data_rva):
	return _u64(va) + _u32(size) + _u32(data_rva)


def build_minidump(modules, memory_segments = ()):
	"""
	modules: iterable of dicts with keys:
		base, size, name (str or None), bad_rva (optional explicit name RVA)
	memory_segments: iterable of (va, data) tuples
	"""
	stream_specs = []

	# Resolve module name strings first so we can assign RVAs.
	name_blobs = {}
	module_inputs = []
	for module in modules:
		if module.get('bad_rva') is not None:
			module_inputs.append((module, module['bad_rva']))
		elif module.get('name') is None:
			module_inputs.append((module, 0))
		else:
			module_inputs.append((module, None))

	# Layout: header(32) + directory(12 per stream) then stream payloads.
	stream_types = [
		MINIDUMP_STREAM_TYPE.SystemInfoStream,
		MINIDUMP_STREAM_TYPE.ModuleListStream,
	]
	if memory_segments:
		stream_types.append(MINIDUMP_STREAM_TYPE.MemoryListStream)

	directory_size = 12 * len(stream_types)
	cursor = 32 + directory_size

	sysinfo_data = build_system_info()
	sysinfo_rva = cursor
	cursor += len(sysinfo_data)

	# Strings live immediately after the module list payload.
	record_count = len(module_inputs)
	module_list_overhead = 4 + record_count * 108
	strings_rva = cursor + module_list_overhead
	string_cursor = strings_rva
	resolved = []
	for module, forced_rva in module_inputs:
		if forced_rva is not None:
			resolved.append((module, forced_rva))
			continue
		blob = _utf16_rva_payload(module['name'])
		rva = string_cursor
		name_blobs[rva] = blob
		string_cursor += len(blob)
		resolved.append((module, rva))

	module_list = io.BytesIO()
	module_list.write(_u32(record_count))
	for module, name_rva in resolved:
		module_list.write(build_module_record(
			module['base'], module['size'], name_rva,
			timestamp = module.get('timestamp', 0x11223344)))
	module_list_data = module_list.getvalue()
	module_list_rva = cursor
	cursor += len(module_list_data)

	# Emit the actual string payloads.
	string_payload = b''.join(name_blobs[rva] for rva in sorted(name_blobs))
	strings_actual_rva = cursor
	cursor += len(string_payload)
	assert strings_actual_rva == strings_rva

	mem_rva = None
	mem_data = b''
	if memory_segments:
		descriptors = io.BytesIO()
		descriptors.write(_u32(len(memory_segments)))
		payload_rva = cursor + 4 + len(memory_segments) * 16
		payload = io.BytesIO()
		data_rva = payload_rva
		for va, data in memory_segments:
			descriptors.write(build_memory_descriptor(va, len(data), data_rva))
			payload.write(data)
			data_rva += len(data)
		mem_data = descriptors.getvalue()
		mem_rva = cursor
		cursor += len(mem_data)
		mem_payload_rva = cursor
		assert mem_payload_rva == payload_rva
		cursor += len(payload.getvalue())
		mem_data += payload.getvalue()

	# Assemble directory.
	directory = io.BytesIO()
	directory.write(_u32(MINIDUMP_STREAM_TYPE.SystemInfoStream.value))
	directory.write(_u32(len(sysinfo_data)) + _u32(sysinfo_rva))
	directory.write(_u32(MINIDUMP_STREAM_TYPE.ModuleListStream.value))
	directory.write(_u32(len(module_list_data)) + _u32(module_list_rva))
	if memory_segments:
		directory.write(_u32(MINIDUMP_STREAM_TYPE.MemoryListStream.value))
		directory.write(_u32(len(mem_data)) + _u32(mem_rva))

	header = io.BytesIO()
	header.write(b'MDMP')
	header.write(_u16(0xa793))          # Version
	header.write(_u16(0))               # ImplementationVersion
	header.write(_u32(len(stream_types)))
	header.write(_u32(32))              # StreamDirectoryRva
	header.write(_u32(0))               # CheckSum
	header.write(b'\x00' * 4)           # TimeDateStamp
	header.write(_u64(0))               # Flags

	out = io.BytesIO()
	out.write(header.getvalue())
	out.write(directory.getvalue())
	out.write(sysinfo_data)
	out.write(module_list_data)
	out.write(string_payload)
	if memory_segments:
		out.write(mem_data)
	return out.getvalue()
