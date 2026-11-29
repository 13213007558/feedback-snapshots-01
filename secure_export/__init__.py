"""Safe YAML export pipeline with consumer admission control.

This package turns legacy YAML configuration services (documents that may rely
on the old unsafe ``yaml.Loader`` type interpretation and on custom tags) into
artifacts that can be validated against a per-consumer *admission manifest*
(an allow-list of permitted YAML tags and Python value types) before release.

The pipeline never publishes a document that fails admission. On failure it
returns a structured report whose problems carry source locations
(``file``/``line``/``column``) while the original input stays untouched.
"""

from .errors import (
    ExportError,
    ValidationError,
    ValidationReport,
    Problem,
)
from .policy import AdmissionPolicy, TypeSpec, load_policy
from .loader import AdmissionLoader, AdmissionDumper, load_configuration, CustomTag
from .exporter import ExportResult, export_configuration

__all__ = [
    "ExportError",
    "ValidationError",
    "ValidationReport",
    "Problem",
    "AdmissionPolicy",
    "TypeSpec",
    "load_policy",
    "AdmissionLoader",
    "AdmissionDumper",
    "load_configuration",
    "CustomTag",
    "ExportResult",
    "export_configuration",
]
