"""Deterministic synthetic minidump builders for thread-context acceptance checks.

The layouts are hand-packed according to the public MINIDUMP format:
32 byte header, a 12 byte per-entry stream directory, a MINIDUMP_SYSTEM_INFO
stream (x64), a MINIDUMP_THREAD_LIST stream (4 byte count + 48 byte thread
entries) and one context blob per thread at the RVA advertised by its own
``MINIDUMP_THREAD.ThreadContext`` location.

Several truncation shapes used by the acceptance scenario are supported:

* ``file_eof``          -- the bad context is the last record and only half of
                           its bytes exist before EOF while the descriptor
                           still advertises the full canonical size;
* ``short_descriptor``  -- the descriptor itself advertises only the stored
                           (half) context length;
* ``huge_declared``     -- the descriptor advertises a gigantic DataSize while
                           only a tiny context prefix is present;
* ``fixed_stride``      -- contexts occupy fixed full-size slots, the bad slot
                           has a half prefix followed by zero padding.
"""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional

AMD64_ARCH = 9
INTEL_ARCH = 0

AMD64_CONTEXT_SIZE = 1232   # 0x4D0
WOW64_CONTEXT_SIZE = 716    # 0x2CC

HEADER_SIZE = 32
DIRECTORY_RVA = HEADER_SIZE
DIR_ENTRY_SIZE = 12
THREAD_ENTRY_SIZE = 48


# (attribute name, offset) of the x64 general purpose registers through Rip.
AMD64_GPR_OFFSETS = [
    ('Rax', 0x78), ('Rcx', 0x80), ('Rdx', 0x88), ('Rbx', 0x90),
    ('Rsp', 0x98), ('Rbp', 0xA0), ('Rsi', 0xA8), ('Rdi', 0xB0),
    ('R8', 0xB8), ('R9', 0xC0), ('R10', 0xC8), ('R11', 0xD0),
    ('R12', 0xD8), ('R13', 0xE0), ('R14', 0xE8), ('R15', 0xF0),
    ('Rip', 0xF8),
]

WOW64_GPR_OFFSETS = [
    ('Eax', 176), ('Ebp', 180), ('Eip', 184), ('Esp', 196),
]


def system_info_blob(arch: int = AMD64_ARCH) -> bytes:
    common = struct.pack('<HHHBB', arch, 0, 0, 4, 1)       # arch/level/rev/ncpu/ProductType
    common += struct.pack('<IIII', 10, 0, 19045, 2)        # major/minor/build/platform
    common += struct.pack('<I', 0)                          # CSDVersionRva
    common += struct.pack('<HH', 0, 0)                      # SuiteMask/Reserved2
    if arch == AMD64_ARCH:
        return common + struct.pack('<QQ', 0, 0)            # ProcessorFeatures[2] (48 bytes)
    return common + b'\x00' * 12 + struct.pack('<III', 0, 0, 0)  # x86 vendor/features (56)


def amd64_context(tid: int, dump_base: int, size: int = AMD64_CONTEXT_SIZE):
    """Return ``(blob, ground_truth_registers)`` with unique marker values."""
    blob = bytearray(size)
    struct.pack_into('<I', blob, 0x30, 0x0010003F)         # ContextFlags CONTEXT_ALL_AMD64
    truth: Dict[str, int] = {}
    for index, (name, offset) in enumerate(AMD64_GPR_OFFSETS):
        value = (dump_base + (tid & 0xFFFF) * 0x1000 + index * 0x1000) & 0xFFFFFFFFFFFFFFFF
        struct.pack_into('<Q', blob, offset, value)
        truth[name] = value
    pattern_len = min(128, max(0, size - 0x100))
    for i in range(pattern_len):
        blob[0x100 + i] = (tid * 17 + i) & 0xFF
    return bytes(blob), truth


def wow64_context(tid: int, dump_base: int, size: int = WOW64_CONTEXT_SIZE):
    blob = bytearray(size)
    struct.pack_into('<I', blob, 0, 0x0001003F)             # ContextFlags
    truth: Dict[str, int] = {}
    for index, (name, offset) in enumerate(WOW64_GPR_OFFSETS):
        value = (dump_base + (tid & 0xFFFF) * 0x1000 + index * 0x100) & 0xFFFFFFFF
        struct.pack_into('<I', blob, offset, value)
        truth[name] = value
    for i in range(min(64, max(0, size - 204))):
        blob[204 + i] = (tid * 13 + i) & 0xFF
    return bytes(blob), truth


@dataclass
class ThreadSpec:
    tid: int
    context: bytes
    declared_size: Optional[int] = None
    stride: Optional[int] = None

    def descriptor_size(self) -> int:
        return len(self.context) if self.declared_size is None else self.declared_size


@dataclass
class BuiltDump:
    path: str
    arch: int
    thread_rvas: Dict[int, int] = field(default_factory=dict)
    thread_ranges: Dict[int, tuple] = field(default_factory=dict)
    truth: Dict[int, Dict[str, int]] = field(default_factory=dict)
    specs: List[ThreadSpec] = field(default_factory=list)


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def build_minidump(path: str, specs: List[ThreadSpec], *, arch: int = AMD64_ARCH,
                   truth: Optional[Dict[int, Dict[str, int]]] = None,
                   alignment: int = 16) -> BuiltDump:
    """Assemble a minidump file at ``path`` and return layout/ground-truth maps."""
    sys_blob = system_info_blob(arch)
    thread_count = len(specs)
    thread_list_size = 4 + THREAD_ENTRY_SIZE * thread_count
    directory_size = DIR_ENTRY_SIZE * 2

    cursor = _align_up(DIRECTORY_RVA + directory_size, alignment)
    sys_rva = cursor
    cursor += len(sys_blob)

    thread_list_rva = _align_up(cursor, alignment)
    cursor = thread_list_rva + thread_list_size

    context_rvas: Dict[int, int] = {}
    context_ranges: Dict[int, tuple] = {}
    for spec in specs:
        cursor = _align_up(cursor, alignment)
        rva = cursor
        context_rvas[spec.tid] = rva
        declared = spec.descriptor_size()
        context_ranges[spec.tid] = (rva, rva + declared)
        if spec.stride is not None:
            cursor = rva + spec.stride
        else:
            cursor = rva + len(spec.context)
    file_size = cursor

    image = bytearray(file_size)

    # Header (32 bytes; real Flags is u64, the library reads its low u32).
    header = b'MDMP'
    header += struct.pack('<HH', 1, 0)
    header += struct.pack('<I', 2)
    header += struct.pack('<I', DIRECTORY_RVA)
    header += struct.pack('<I', 0)
    header += struct.pack('<I', 0)
    header += struct.pack('<Q', 0)
    image[0:HEADER_SIZE] = header

    # Directory: SystemInfoStream (7), ThreadListStream (3).
    directory = struct.pack('<III', 7, len(sys_blob), sys_rva)
    directory += struct.pack('<III', 3, thread_list_size, thread_list_rva)
    image[DIRECTORY_RVA:DIRECTORY_RVA + len(directory)] = directory

    image[sys_rva:sys_rva + len(sys_blob)] = sys_blob

    table = bytearray(struct.pack('<I', thread_count))
    for spec in specs:
        rva = context_rvas[spec.tid]
        declared = spec.descriptor_size()
        table += struct.pack('<IIII', spec.tid, 0, 0x20, 0)          # id/suspend/class/priority
        table += struct.pack('<Q', 0x70000000 + spec.tid * 0x1000)   # Teb
        table += struct.pack('<Q', 0x10000 + spec.tid * 0x10000)     # Stack VA
        table += struct.pack('<II', 0x1000, 0)                       # Stack location (dummy)
        table += struct.pack('<II', declared, rva)                   # ThreadContext location
    assert len(table) == thread_list_size
    image[thread_list_rva:thread_list_rva + thread_list_size] = table

    for spec in specs:
        rva = context_rvas[spec.tid]
        image[rva:rva + len(spec.context)] = spec.context

    with open(path, 'wb') as handle:
        handle.write(image)

    return BuiltDump(
        path=path,
        arch=arch,
        thread_rvas=context_rvas,
        thread_ranges=context_ranges,
        truth=truth or {},
        specs=list(specs),
    )


def healthy_specs(dump_base: int, tids=(101, 202, 303), arch: int = AMD64_ARCH):
    specs = []
    truth: Dict[int, Dict[str, int]] = {}
    builder = amd64_context if arch == AMD64_ARCH else wow64_context
    for tid in tids:
        blob, values = builder(tid, dump_base)
        specs.append(ThreadSpec(tid=tid, context=blob))
        truth[tid] = values
    return specs, truth


def scenario_specs(dump_base: int, bad_tid: int = 505, mode: str = 'file_eof',
                   healthy_tids=(404, 606), arch: int = AMD64_ARCH):
    """Build specs for a dump with one bad thread sandwiched by healthy ones."""
    builder = amd64_context if arch == AMD64_ARCH else wow64_context
    full_size = AMD64_CONTEXT_SIZE if arch == AMD64_ARCH else WOW64_CONTEXT_SIZE
    half = full_size // 2

    specs: List[ThreadSpec] = []
    truth: Dict[int, Dict[str, int]] = {}
    for tid in healthy_tids:
        blob, values = builder(tid, dump_base)
        specs.append(ThreadSpec(tid=tid, context=blob))
        truth[tid] = values

    full_blob, bad_truth = builder(bad_tid, dump_base, size=full_size)
    truth[bad_tid] = bad_truth
    if mode == 'file_eof':
        # Bad thread placed last by caller ordering; only the prefix is stored.
        specs.append(ThreadSpec(tid=bad_tid, context=full_blob[:half],
                                declared_size=full_size))
    elif mode == 'short_descriptor':
        specs.append(ThreadSpec(tid=bad_tid, context=full_blob[:half]))
    elif mode == 'huge_declared':
        specs.append(ThreadSpec(tid=bad_tid, context=full_blob[:64],
                                declared_size=0xFFFFFFFF))
    elif mode == 'fixed_stride':
        specs.append(ThreadSpec(tid=bad_tid, context=full_blob[:half],
                                declared_size=full_size, stride=full_size))
    else:
        raise ValueError('unknown mode %r' % mode)
    return specs, truth
