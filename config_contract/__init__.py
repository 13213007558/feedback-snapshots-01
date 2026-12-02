"""Explicit path type contracts for the PyYAML-based config service.

Public entry points:

* :func:`config_contract.load` / :func:`config_contract.load_all` — strict
  single-document and multi-document loaders (raise
  :class:`~config_contract.contract.ContractTypeError` on contract mismatch).
* :func:`config_contract.validate` — non-throwing report with constructed
  objects and structured :class:`~config_contract.contract.ContractViolation`
  locations.
* :func:`config_contract.load_file`, :func:`config_contract.load_all_file`,
  :func:`config_contract.validate_file`, :func:`config_contract.check_paths`
  — file and file-set entry points.

The default convention is :data:`config_contract.contract.DEFAULT_CONTRACTS`:
``release.date_code`` and ``deployments[].date_code`` must be strings; every
other date keeps PyYAML SafeLoader's normal resolution.
"""

from .contract import (
    DEFAULT_CONTRACTS,
    DATE_CODE_PATH,
    DEPLOYMENT_DATE_CODE_PATH,
    ContractReport,
    ContractTypeError,
    ContractViolation,
    ContractSafeLoader,
    DocumentReport,
    PathTypeContract,
    canonical_path,
    check_paths,
    format_violations,
    load,
    load_all,
    load_all_file,
    load_file,
    parse_path_pattern,
    type_name,
    validate,
    validate_all,
    validate_file,
)

__version__ = "1.0.0"

__all__ = [
    "DEFAULT_CONTRACTS",
    "DATE_CODE_PATH",
    "DEPLOYMENT_DATE_CODE_PATH",
    "ContractReport",
    "ContractTypeError",
    "ContractViolation",
    "ContractSafeLoader",
    "DocumentReport",
    "PathTypeContract",
    "canonical_path",
    "check_paths",
    "format_violations",
    "load",
    "load_all",
    "load_all_file",
    "load_file",
    "parse_path_pattern",
    "type_name",
    "validate",
    "validate_all",
    "validate_file",
    "__version__",
]
