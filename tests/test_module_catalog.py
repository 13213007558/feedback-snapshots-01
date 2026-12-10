import asyncio

import pytest

from minidump.minidumpfile import MinidumpFile
from minidump.aminidumpfile import AMinidumpFile
from minidump.modulecatalog import ModuleCatalog
from minidump.exceptions import (
	MinidumpModuleNameNotFoundError,
	MinidumpModuleNameUnavailableError,
	MinidumpModuleAmbiguousError,
	MinidumpAddressNotInModuleError,
)

from tests.synthdump import build_minidump


FOO = r'C:\Windows\System32\foo.dll'
FOOBAR = r'C:\Windows\System32\foobar.dll'
DAMAGED_RVA = 0x0BADF00D


def make_dump(order = ('good', 'similar', 'damaged')):
	records = {
		'good': {'base': 0x10000000, 'size': 0x10000, 'name': FOO},
		'similar': {'base': 0x20000000, 'size': 0x20000, 'name': FOOBAR},
		'damaged': {'base': 0x30000000, 'size': 0x10000,
					'name': None, 'bad_rva': DAMAGED_RVA},
	}
	chosen = [records[key] for key in order]
	return build_minidump(chosen, memory_segments=(
		(0x10000100, b'NEEDLE-1234' * 8),
		(0x20000100, b'OTHER' * 16),
	))


@pytest.fixture
def dump_bytes():
	return make_dump()


def test_module_preview_lists_all_three_records(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	assert len(mf.modules.modules) == 3
	rows = mf.modules.to_table()
	# header + one row per source record, damaged entry still listed
	assert len(rows) == 4


def test_identity_base_name_and_record_range_align(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	modules = mf.modules.modules

	good, similar, damaged = modules

	assert good.module_index == 0
	assert similar.module_index == 1
	assert damaged.module_index == 2

	assert good.baseaddress == 0x10000000
	assert good.endaddress == 0x10010000
	assert similar.baseaddress == 0x20000000
	assert similar.endaddress == 0x20020000
	assert damaged.baseaddress == 0x30000000
	assert damaged.endaddress == 0x30010000

	# source MINIDUMP_MODULE records are 108 bytes, tightly packed after count
	for index, module in enumerate(modules):
		assert module.record_size == 108
		assert module.record_end_rva - module.record_rva == 108
		if index:
			assert module.record_rva == modules[index - 1].record_end_rva

	assert good.name == FOO
	assert similar.name == FOOBAR
	assert damaged.name is None
	assert damaged.module_name_rva == DAMAGED_RVA


def test_damaged_module_carries_only_its_own_error(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	good, similar, damaged = mf.modules.modules

	assert good.errors == []
	assert similar.errors == []
	assert len(damaged.errors) == 1
	error = damaged.errors[0]
	assert isinstance(error, MinidumpModuleNameUnavailableError)
	assert error.module_index == 2
	assert error.name_rva == DAMAGED_RVA
	assert damaged.name_available is False
	assert good.name_available is True


def test_exact_name_does_not_alias_similar_module(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	catalog = mf.modules.get_catalog()

	foo = catalog.get_by_name('foo.dll')
	assert foo.name == FOO
	assert foo.baseaddress == 0x10000000

	foobar = catalog.get_by_name('foobar.dll')
	assert foobar.name == FOOBAR
	assert foobar.baseaddress == 0x20000000

	# case-insensitive and path-tolerant
	assert catalog.get_by_name('FOO.DLL') is foo
	assert catalog.get_by_name(FOO) is foo

	# prefix/substring short queries resolve uniquely, never to the wrong record
	assert catalog.get_by_name('foob') is foobar
	assert catalog.get_by_name('bar') is foobar


def test_damaged_module_reachable_by_identity_but_not_by_name(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	catalog = mf.modules.get_catalog()

	# The damaged record cannot be claimed through a healthy module's name.
	with pytest.raises(MinidumpModuleNameNotFoundError):
		catalog.get_by_name('missing-name.dll')

	# ...but it remains fully usable through its own identity / address, and
	# the failure it carries is attributed only to that record.
	by_index = catalog.get_by_index(2)
	assert by_index.baseaddress == 0x30000000
	assert by_index.name is None
	assert catalog.get_by_address(0x30000500) is by_index
	assert isinstance(by_index.errors[0], MinidumpModuleNameUnavailableError)
	assert by_index.errors[0].module_index == 2


def test_all_nameless_dump_surfaces_attributed_error():
	data = build_minidump([
		{'base': 0x60000000, 'size': 0x10000, 'name': None, 'bad_rva': DAMAGED_RVA},
	])
	mf = MinidumpFile.parse_bytes(data)
	catalog = mf.modules.get_catalog()
	with pytest.raises(MinidumpModuleNameUnavailableError) as exc:
		catalog.get_by_name('whatever.dll')
	assert exc.value.module_index == 0
	assert exc.value.name_rva == DAMAGED_RVA
	# identity/address access still works for the nameless record
	assert catalog.get_by_address(0x60000100).baseaddress == 0x60000000


def test_unknown_name_raises_not_found(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	catalog = mf.modules.get_catalog()
	with pytest.raises(MinidumpModuleNameNotFoundError):
		catalog.get_by_name('totally-unknown.dll')


def test_address_lookup(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	catalog = mf.modules.get_catalog()

	assert catalog.get_by_address(0x10000000).name == FOO
	assert catalog.get_by_address(0x2001FFFF).name == FOOBAR
	with pytest.raises(MinidumpAddressNotInModuleError):
		catalog.get_by_address(0x90000000)


def test_access_order_independence():
	# Reordering source records must not change which record a name resolves to.
	scenarios = [
		('good', 'similar', 'damaged'),
		('damaged', 'good', 'similar'),
		('similar', 'damaged', 'good'),
		('damaged', 'similar', 'good'),
	]
	for order in scenarios:
		data = make_dump(order)
		mf = MinidumpFile.parse_bytes(data)
		catalog = mf.modules.get_catalog()

		# exercise lookups in different orders too
		first_pass = [
			catalog.get_by_name('foobar.dll'),
			catalog.get_by_name('foo.dll'),
			catalog.get_by_address(0x30000010),
		]
		second_pass = [
			catalog.get_by_address(0x30000010),
			catalog.get_by_name('foo.dll'),
			catalog.get_by_name('foobar.dll'),
		]

		foobar, foo, damaged = first_pass
		assert foo.baseaddress == 0x10000000
		assert foobar.baseaddress == 0x20000000
		assert damaged.baseaddress == 0x30000000
		assert damaged.name is None
		assert [m.baseaddress for m in second_pass] == [
			damaged.baseaddress, foo.baseaddress, foobar.baseaddress]

		# provenance follows the reordered records
		damaged_index = [
			m.module_index for m in mf.modules.modules if m.name is None][0]
		assert catalog.get_by_index(damaged_index) is damaged


def test_reader_lookup_and_search_stay_within_correct_module(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	reader = mf.get_reader()

	foo = reader.get_module_by_name('foo.dll')
	foobar = reader.get_module_by_name('foobar.dll')
	assert foo.baseaddress == 0x10000000
	assert foobar.baseaddress == 0x20000000

	# search_module only scans the memory range of the resolved module
	hits = reader.search_module('foo.dll', b'NEEDLE')
	assert hits and all(0x10000000 <= addr < 0x10010000 for addr in hits)

	# unknown names return None at the reader boundary (catalog raises)
	assert reader.get_module_by_name('missing-name.dll') is None

	assert reader.get_module_at_address(0x20000000) is foobar


def test_duplicate_names_are_ambiguous_not_silently_aliased():
	data = build_minidump([
		{'base': 0x40000000, 'size': 0x10000, 'name': r'C:\a\dup.dll'},
		{'base': 0x50000000, 'size': 0x10000, 'name': r'C:\b\dup.dll'},
	])
	mf = MinidumpFile.parse_bytes(data)
	catalog = mf.modules.get_catalog()
	with pytest.raises(MinidumpModuleAmbiguousError) as exc:
		catalog.get_by_name('dup.dll')
	assert len(exc.value.matches) == 2
	# address access still distinguishes the two copies
	assert catalog.get_by_address(0x40000100).baseaddress == 0x40000000
	assert catalog.get_by_address(0x50000100).baseaddress == 0x50000000


def test_async_reader_matches_sync_behavior(dump_bytes):
	import io
	from minidump.aminidumpfile import AsyncFile

	async def scenario():
		handle = AsyncFile.__new__(AsyncFile)
		handle.filename = ''
		handle.fhandle = io.BytesIO(dump_bytes)
		mf = await AMinidumpFile.parse_external(handle)
		reader = mf.get_reader()
		foo = reader.get_module_by_name('foo.dll')
		foobar = reader.get_module_by_name('foobar.dll')
		assert foo.baseaddress == 0x10000000
		assert foobar.baseaddress == 0x20000000
		assert reader.get_module_at_address(0x10000010) is foo
		assert reader.get_module_by_name('missing-name.dll') is None

	asyncio.run(scenario())


def test_damaged_module_never_appears_in_name_index(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	catalog = mf.modules.get_catalog()
	assert sorted(catalog.names()) == ['foo.dll', 'foobar.dll']
	assert {m.module_index for m in catalog.damaged_modules()} == {2}


def test_catalog_build_is_lazy(dump_bytes):
	mf = MinidumpFile.parse_bytes(dump_bytes)
	assert mf.modules._catalog is None
	mf.modules.get_catalog()
	assert mf.modules._catalog is not None
	# cached, same instance on repeat access
	assert mf.modules.get_catalog() is mf.modules._catalog


def test_unloaded_modules_keep_separate_namespace():
	from types import SimpleNamespace

	loaded = [SimpleNamespace(
		module_index = 0, name = r'C:\win\a.dll',
		baseaddress = 0x1000, endaddress = 0x2000, errors = [])]
	unloaded = [SimpleNamespace(
		name = r'C:\old\gone.dll', baseaddress = 0x9000, endaddress = 0xa000)]

	catalog = ModuleCatalog(loaded, unloaded)
	assert catalog.get_by_name('a.dll') is loaded[0]
	assert catalog.get_unloaded_by_name('gone.dll') is unloaded[0]
	assert catalog.get_unloaded_by_name('nope.dll') is None
	# address lookup only covers loaded ranges
	assert catalog.get_by_address(0x1500) is loaded[0]
	with pytest.raises(MinidumpAddressNotInModuleError):
		catalog.get_by_address(0x9500)
