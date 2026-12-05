"""
Parsel lets you extract text from XML/HTML documents using XPath
or CSS selectors
"""

__author__ = "Scrapy project"
__email__ = "info@scrapy.org"
__version__ = "1.12.1"
__all__ = [
    "AbsoluteXPathWarning",
    "AccessDecision",
    "FieldBinding",
    "FieldContract",
    "FormatEntry",
    "PurposeScope",
    "Reconciliation",
    "ReconciledField",
    "RecordProjection",
    "ScopedRecord",
    "ScopedRecordSet",
    "Selector",
    "SelectorList",
    "FieldView",
    "access",
    "css2xpath",
    "xpathfuncs",
]

from parsel import access, xpathfuncs
from parsel.access import (
    AccessDecision,
    FieldBinding,
    FieldContract,
    FieldView,
    FormatEntry,
    PurposeScope,
    Reconciliation,
    ReconciledField,
    RecordProjection,
    ScopedRecord,
    ScopedRecordSet,
)
from parsel.csstranslator import css2xpath
from parsel.selector import AbsoluteXPathWarning, Selector, SelectorList

xpathfuncs.setup()
