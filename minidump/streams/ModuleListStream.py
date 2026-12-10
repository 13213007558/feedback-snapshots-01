#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
import io
import ntpath
from minidump.common_structs import *
from minidump.exceptions import MinidumpModuleNameUnavailableError
from minidump.modulecatalog import ModuleCatalog

class MinidumpModule:
	def __init__(self):
		self.name = None
		self.baseaddress = None
		self.size = None
		self.endaddress = None

		self.versioninfo = None
		self.checksum = None
		self.timestamp = None

		# identity / provenance of the source MINIDUMP_MODULE record
		self.module_index = None
		self.module_name_rva = None
		self.record_rva = None
		self.record_size = None
		self.record_end_rva = None
		self.errors = []

	@staticmethod
	def _read_name(name_rva, buff):
		"""
		Resolves a module name RVA. Returns ``None`` when the RVA does not
		point at a complete, decodable string so a single damaged module
		record can never borrow another module's name.
		"""
		if name_rva is None or name_rva == 0:
			return None
		try:
			pos = buff.tell()
			buff.seek(0, io.SEEK_END)
			file_size = buff.tell()
			if name_rva + 4 > file_size:
				buff.seek(pos, 0)
				return None
			buff.seek(name_rva, 0)
			length = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
			if length == 0 or name_rva + 4 + length > file_size:
				buff.seek(pos, 0)
				return None
			raw = buff.read(length)
			buff.seek(pos, 0)
		except Exception:
			return None
		if len(raw) != length:
			return None
		try:
			return raw.decode('utf-16-le')
		except Exception:
			return None

	@staticmethod
	async def _aread_name(name_rva, buff):
		"""Async counterpart of :meth:`_read_name`."""
		if name_rva is None or name_rva == 0:
			return None
		try:
			pos = buff.tell()
			await buff.seek(0, io.SEEK_END)
			file_size = buff.tell()
			if name_rva + 4 > file_size:
				await buff.seek(pos, 0)
				return None
			await buff.seek(name_rva, 0)
			length = int.from_bytes(await buff.read(4), byteorder = 'little', signed = False)
			if length == 0 or name_rva + 4 + length > file_size:
				await buff.seek(pos, 0)
				return None
			raw = await buff.read(length)
			await buff.seek(pos, 0)
		except Exception:
			return None
		if len(raw) != length:
			return None
		try:
			return raw.decode('utf-16-le')
		except Exception:
			return None

	@staticmethod
	def parse(mod, buff, module_index = None, record_rva = None, record_size = None):
		"""
		mod: MINIDUMP_MODULE
		buff: file handle
		"""
		mm = MinidumpModule()
		mm.module_index = module_index
		mm.module_name_rva = mod.ModuleNameRva
		mm.record_rva = record_rva
		mm.record_size = record_size
		if record_rva is not None and record_size is not None:
			mm.record_end_rva = record_rva + record_size
		mm.baseaddress = mod.BaseOfImage
		mm.size = mod.SizeOfImage
		mm.checksum = mod.CheckSum
		mm.timestamp = mod.TimeDateStamp
		mm.name = MinidumpModule._read_name(mod.ModuleNameRva, buff)
		if mm.name is None:
			mm.errors.append(
				MinidumpModuleNameUnavailableError(
					'Module #%s name is unavailable (ModuleNameRva=0x%x)' % (
						module_index, mod.ModuleNameRva or 0),
					module_index = module_index,
					name_rva = mod.ModuleNameRva,
				)
			)
		mm.versioninfo = mod.VersionInfo
		mm.endaddress = mm.baseaddress + mm.size
		return mm

	@staticmethod
	async def aparse(mod, buff, module_index = None, record_rva = None, record_size = None):
		"""
		mod: MINIDUMP_MODULE
		buff: file handle
		"""
		mm = MinidumpModule()
		mm.module_index = module_index
		mm.module_name_rva = mod.ModuleNameRva
		mm.record_rva = record_rva
		mm.record_size = record_size
		if record_rva is not None and record_size is not None:
			mm.record_end_rva = record_rva + record_size
		mm.baseaddress = mod.BaseOfImage
		mm.size = mod.SizeOfImage
		mm.checksum = mod.CheckSum
		mm.timestamp = mod.TimeDateStamp
		mm.name = await MinidumpModule._aread_name(mod.ModuleNameRva, buff)
		if mm.name is None:
			mm.errors.append(
				MinidumpModuleNameUnavailableError(
					'Module #%s name is unavailable (ModuleNameRva=0x%x)' % (
						module_index, mod.ModuleNameRva or 0),
					module_index = module_index,
					name_rva = mod.ModuleNameRva,
				)
			)
		mm.versioninfo = mod.VersionInfo
		mm.endaddress = mm.baseaddress + mm.size
		return mm

	@property
	def name_available(self):
		return self.name is not None

	@property
	def key(self):
		"""
		Stable identity of the module. A module without a resolvable name is
		keyed by its source record index so it can never collide with a named
		module that happens to load at a similar address.
		"""
		if self.name_available:
			return ('name', self.module_index, self.name)
		return ('index', self.module_index, None)

	def basename(self):
		if not self.name_available:
			return None
		return ntpath.basename(self.name)

	def inrange(self, memory_loc):
		return self.baseaddress <= memory_loc < self.endaddress

	@staticmethod
	def get_header():
		return [
			'Module name',
			'BaseAddress',
			'Size',
			'Endaddress',
			'Timestamp',
		]

	def to_row(self):
		return [
			str(self.name),
			'0x%08x' % self.baseaddress,
			hex(self.size),
			'0x%08x' % self.endaddress,
			'0x%08x' % self.timestamp,
		]


	def __str__(self):
		return 'Module name: %s BaseAddress: 0x%08x Size: 0x%x Endaddress: 0x%08x' % (self.name, self.baseaddress, self.size, self.endaddress)

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms646997(v=vs.85).aspx
class VS_FIXEDFILEINFO:
	def __init__(self):
		self.dwSignature = None
		self.dwStrucVersion = None
		self.dwFileVersionMS = None
		self.dwFileVersionLS = None
		self.dwProductVersionMS = None
		self.dwProductVersionLS = None
		self.dwFileFlagsMask = None
		self.dwFileFlags = None
		self.dwFileOS = None
		self.dwFileType = None
		self.dwFileSubtype = None
		self.dwFileDateMS = None
		self.dwFileDateLS = None

	def get_size(self):
		return 13*4

	def to_bytes(self):
		t = self.dwSignature.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwStrucVersion.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileVersionMS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileVersionLS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwProductVersionMS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwProductVersionLS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileFlagsMask.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileFlags.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileOS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileType.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileSubtype.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileDateMS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileDateLS.to_bytes(4, byteorder = 'little', signed = False)
		return t

	@staticmethod
	def from_bytes(data):
		return VS_FIXEDFILEINFO.parse(io.BytesIO(data))

	@staticmethod
	def parse(buff):
		vf = VS_FIXEDFILEINFO()
		vf.dwSignature = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwStrucVersion = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileVersionMS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileVersionLS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwProductVersionMS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwProductVersionLS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileFlagsMask = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileFlags = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileOS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileType = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileSubtype = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileDateMS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileDateLS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		return vf

	def __str__(self):
		t = ''
		for k in self.__dict__:
			t += '%s : %s\r\n' % (k, str(self.__dict__[k]))
		return t

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680392(v=vs.85).aspx
class MINIDUMP_MODULE:
	def __init__(self):
		self.BaseOfImage = None
		self.SizeOfImage = None
		self.CheckSum = 0
		self.TimeDateStamp = None
		self.ModuleNameRva = None
		self.VersionInfo = None
		self.CvRecord = None
		self.MiscRecord = None
		self.Reserved0 = 0
		self.Reserved1 = 0

		#for writer
		self.ModuleName = None

	def get_size(self):
		return 8+4+4+4+4+8+8+VS_FIXEDFILEINFO().get_size() + 2 * MINIDUMP_LOCATION_DESCRIPTOR().get_size()

	def to_bytes(self):
		t = self.BaseOfImage.to_bytes(8, byteorder = 'little', signed = False)
		t += self.SizeOfImage.to_bytes(4, byteorder = 'little', signed = False)
		t += self.CheckSum.to_bytes(4, byteorder = 'little', signed = False)
		t += self.TimeDateStamp.to_bytes(4, byteorder = 'little', signed = False)
		t += self.ModuleNameRva.to_bytes(4, byteorder = 'little', signed = False)
		t += self.VersionInfo.to_bytes()
		t += self.CvRecord.to_bytes()
		t += self.MiscRecord.to_bytes()
		t += self.Reserved0.to_bytes(8, byteorder = 'little', signed = False)
		t += self.Reserved1.to_bytes(8, byteorder = 'little', signed = False)
		return t

	@staticmethod
	def parse(buff):
		mm = MINIDUMP_MODULE()
		mm.BaseOfImage = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		mm.SizeOfImage = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.CheckSum = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.TimeDateStamp = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.ModuleNameRva = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.VersionInfo = VS_FIXEDFILEINFO.parse(buff)
		mm.CvRecord = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)
		mm.MiscRecord = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)
		mm.Reserved0 = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		mm.Reserved1 = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		return mm

	def __str__(self):
		t = ''
		for k in self.__dict__:
			t += '%s : %s\r\n' % (k, str(self.__dict__[k]))
		return t

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680391(v=vs.85).aspx
class MINIDUMP_MODULE_LIST:
	def __init__(self):
		self.NumberOfModules = None
		self.Modules = []

	def get_size(self):
		return 4 + len(self.Modules) * MINIDUMP_MODULE().get_size()

	def to_bytes(self):
		t = len(self.Modules).to_bytes(4, byteorder = 'little', signed = False)
		for module in self.Modules:
			t += module.to_bytes()
		return t

	@staticmethod
	def parse(buff):
		mml = MINIDUMP_MODULE_LIST()
		mml.NumberOfModules = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		for _ in range(mml.NumberOfModules):
			mml.Modules.append(MINIDUMP_MODULE.parse(buff))

		return mml

class MinidumpModuleList:
	def __init__(self):
		self.modules = []
		self._catalog = None

	@staticmethod
	def parse(dir, buff):
		t = MinidumpModuleList()
		buff.seek(dir.Location.Rva)
		chunk = io.BytesIO(buff.read(dir.Location.DataSize))
		mtl = MINIDUMP_MODULE_LIST.parse(chunk)
		record_size = MINIDUMP_MODULE().get_size()
		# first MINIDUMP_MODULE starts right after the 4-byte NumberOfModules
		first_record_rva = dir.Location.Rva + 4
		for index, mod in enumerate(mtl.Modules):
			record_rva = first_record_rva + index * record_size
			t.modules.append(MinidumpModule.parse(
				mod, buff, module_index = index,
				record_rva = record_rva, record_size = record_size))
		return t

	@staticmethod
	async def aparse(dir, buff):
		t = MinidumpModuleList()
		await buff.seek(dir.Location.Rva)
		chunk_data = await buff.read(dir.Location.DataSize)
		chunk = io.BytesIO(chunk_data)
		mtl = MINIDUMP_MODULE_LIST.parse(chunk)
		record_size = MINIDUMP_MODULE().get_size()
		first_record_rva = dir.Location.Rva + 4
		for index, mod in enumerate(mtl.Modules):
			record_rva = first_record_rva + index * record_size
			x = await MinidumpModule.aparse(
				mod, buff, module_index = index,
				record_rva = record_rva, record_size = record_size)
			t.modules.append(x)
		return t

	def get_catalog(self):
		# Lazy: building the index costs nothing unless name/address lookups
		# are actually used, which keeps plain module listings unchanged.
		if self._catalog is None:
			self._catalog = ModuleCatalog(self.modules)
		return self._catalog

	def to_table(self):
		t = []
		t.append(MinidumpModule.get_header())
		for mod in self.modules:
			t.append(mod.to_row())
		return t

	def __str__(self):
		t  = '== ModuleList ==\n' + construct_table(self.to_table())
		return t
