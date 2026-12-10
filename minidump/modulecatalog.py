#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
import ntpath

from minidump.exceptions import (
	MinidumpModuleNameNotFoundError,
	MinidumpModuleNameUnavailableError,
	MinidumpModuleAmbiguousError,
	MinidumpAddressNotInModuleError,
)


def _normalize_name(name):
	if name is None:
		return None
	return ntpath.basename(name).lower()


class ModuleCatalog:
	"""
	Consistent index over the parsed module records.

	A module is reachable through three independent keys that always describe
	the same underlying record:

	* source record index (``module_index``)
	* virtual address range (``baseaddress``/``endaddress``)
	* resolved module name

	Records whose name cannot be resolved are indexed only by index/address.
	They are never inserted into the name table, so a damaged record can never
	be reported as an alias of a similarly named, intact module.
	"""

	def __init__(self, modules, unloaded_modules = None):
		self.modules = list(modules)
		self.unloaded_modules = list(unloaded_modules) if unloaded_modules else []

		self._by_index = {}
		self._by_name = {}
		self._unloaded_by_name = {}
		self._ranges = []

		for module in self.modules:
			self._index_loaded(module)
		for module in self.unloaded_modules:
			self._index_unloaded(module)

	def _index_loaded(self, module):
		index = getattr(module, 'module_index', None)
		if index is not None:
			self._by_index[index] = module

		if getattr(module, 'baseaddress', None) is not None and \
				getattr(module, 'endaddress', None) is not None:
			self._ranges.append((module.baseaddress, module.endaddress, module))

		normalized = _normalize_name(getattr(module, 'name', None))
		if normalized is None:
			return
		self._by_name.setdefault(normalized, []).append(module)

	def _index_unloaded(self, module):
		normalized = _normalize_name(getattr(module, 'name', None))
		if normalized is not None:
			self._unloaded_by_name.setdefault(normalized, []).append(module)

	# ------------------------------------------------------------------ #
	# identity / address access
	# ------------------------------------------------------------------ #
	def get_by_index(self, index):
		try:
			return self._by_index[index]
		except KeyError:
			raise MinidumpModuleNameNotFoundError(
				'No module record with index %s' % index, module_index = index)

	def get_by_address(self, address):
		matches = [
			module for start, end, module in self._ranges
			if start <= address < end
		]
		if len(matches) == 1:
			return matches[0]
		if len(matches) > 1:
			raise MinidumpModuleAmbiguousError(
				'Address 0x%x is covered by %d overlapping modules' % (
					address, len(matches)),
				matches = matches)
		raise MinidumpAddressNotInModuleError(
			'Address 0x%x is not covered by any loaded module' % address,
			address = address)

	# ------------------------------------------------------------------ #
	# name access
	# ------------------------------------------------------------------ #
	def get_by_name(self, name):
		normalized = _normalize_name(name)
		if not normalized:
			raise MinidumpModuleNameNotFoundError('Empty module name lookup')

		exact = self._by_name.get(normalized)
		if exact:
			return self._unique(exact, name)

		prefix = [
			module for modules in self._by_name.values() for module in modules
			if self._module_basename(module).startswith(normalized)
		]
		if prefix:
			return self._unique(self._dedupe(prefix), name)

		substring = [
			module for modules in self._by_name.values() for module in modules
			if normalized in self._module_basename(module)
		]
		if substring:
			return self._unique(self._dedupe(substring), name)

		self._raise_missing(name, normalized)

	def _raise_missing(self, requested, normalized):
		# Only when every loaded record lacks a usable name can the request
		# plausibly target one of them; attribute the failure to those records
		# instead of silently handing back an unrelated, healthy module.
		damaged = [
			module for module in self.modules
			if _normalize_name(getattr(module, 'name', None)) is None
		]
		if damaged and not self._by_name:
			module = damaged[0]
			errors = getattr(module, 'errors', None)
			raise MinidumpModuleNameUnavailableError(
				'Module matching %r has no resolvable name: %s' % (
					requested, errors[0] if errors else 'name unavailable'),
				module_index = getattr(module, 'module_index', None),
				name_rva = getattr(module, 'module_name_rva', None))
		raise MinidumpModuleNameNotFoundError('Could not find module %r' % requested)

	@staticmethod
	def _module_basename(module):
		name = getattr(module, 'name', None)
		return _normalize_name(name) or ''

	@staticmethod
	def _dedupe(modules):
		seen = set()
		unique = []
		for module in modules:
			identity = id(module)
			if identity not in seen:
				seen.add(identity)
				unique.append(module)
		return unique

	def get_unloaded_by_name(self, name):
		normalized = _normalize_name(name)
		if not normalized:
			return None
		exact = self._unloaded_by_name.get(normalized)
		if exact:
			return self._unique(exact, name)
		for modules in self._unloaded_by_name.values():
			for module in modules:
				if normalized in self._module_basename(module):
					return module
		return None

	def _unique(self, modules, requested):
		modules = self._dedupe(modules)
		if len(modules) == 1:
			return modules[0]
		raise MinidumpModuleAmbiguousError(
			'Module name %r matches %d modules: %s' % (
				requested, len(modules),
				', '.join(
					'%s#%s@0x%x' % (
						getattr(m, 'name', '<unnamed>'),
						getattr(m, 'module_index', '?'),
						getattr(m, 'baseaddress', 0) or 0)
					for m in modules)),
			matches = modules)

	# ------------------------------------------------------------------ #
	# unified resolution
	# ------------------------------------------------------------------ #
	def resolve(self, key):
		if isinstance(key, int):
			return self.get_by_address(key)
		return self.get_by_name(key)

	def names(self):
		return sorted(self._by_name.keys())

	def damaged_modules(self):
		return [
			module for module in self.modules
			if getattr(module, 'errors', None)
		]
