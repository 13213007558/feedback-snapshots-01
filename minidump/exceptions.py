
class MinidumpException(Exception):
	"""Generic Exception from minidump module"""
	pass

class MinidumpHeaderSignatureMismatchException(Exception):
	"""Header signature was not correct"""
	pass

class MinidumpHeaderFlagsException(Exception):
	"""Header flags value was not correct"""
	pass

class MinidumpModuleError(MinidumpException):
	"""Base class for errors that can be attributed to a single module record."""
	def __init__(self, message, module_index = None, name_rva = None):
		super().__init__(message)
		self.module_index = module_index
		self.name_rva = name_rva

class MinidumpModuleNameNotFoundError(MinidumpModuleError):
	"""The looked up module name does not match any module in the catalog."""
	pass

class MinidumpModuleNameUnavailableError(MinidumpModuleError):
	"""The target module exists but its name could not be resolved from the dump."""
	pass

class MinidumpModuleAmbiguousError(MinidumpModuleError):
	"""More than one module matches the requested name and no unique record exists."""
	def __init__(self, message, matches = None, module_index = None, name_rva = None):
		super().__init__(message, module_index = module_index, name_rva = name_rva)
		self.matches = list(matches) if matches else []

class MinidumpAddressNotInModuleError(MinidumpModuleError):
	"""No loaded module covers the requested virtual address."""
	def __init__(self, message, address = None, module_index = None, name_rva = None):
		super().__init__(message, module_index = module_index, name_rva = name_rva)
		self.address = address
