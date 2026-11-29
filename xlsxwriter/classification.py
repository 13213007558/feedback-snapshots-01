###############################################################################
#
# Classification - Metadata classification and export policy for XlsxWriter.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2013-2026, John McNamara, jmcnamara@cpan.org
#

"""Helpers for classifying workbook metadata and exporting per audience."""

from typing import Any, Dict, Iterable, Mapping, Optional

from xlsxwriter.exceptions import ClassificationError

# Metadata classifications, from the widest audience to the narrowest.
PUBLIC = "public"
INTERNAL = "internal"

# Accepted export audiences. A "customer" or "external" export contains only
# public metadata. An "internal" export contains all classifications.
INTERNAL_AUDIENCE = "internal"
CUSTOMER_AUDIENCE = "customer"

VALID_CLASSIFICATIONS = (PUBLIC, INTERNAL)
AUDIENCE_CLASSIFICATIONS = {
    INTERNAL_AUDIENCE: INTERNAL,
    CUSTOMER_AUDIENCE: PUBLIC,
    "public": PUBLIC,
    "external": PUBLIC,
}

# Document/app properties that identify a person and are internal unless
# classification explicitly says otherwise.
SENSITIVE_PROPERTIES = {"author", "manager", "last_modified_by"}

VALID_POLICY_KEYS = {
    "default",
    "comments",
    "comment_authors",
    "properties",
    "custom_properties",
    "anonymize_authors",
    "anonymous_author_prefix",
}


def validate_classification(value: Any, name: str = "classification") -> str:
    """Return a validated classification or raise ClassificationError."""

    if value not in VALID_CLASSIFICATIONS:
        valid = "', '".join(VALID_CLASSIFICATIONS)
        raise ClassificationError(
            f"Unknown {name} '{value}'. Expected one of '{valid}'."
        )
    return value


def resolve_audience(audience: Optional[str]) -> str:
    """Resolve an audience name to the classification it may see."""

    if audience is None:
        return INTERNAL
    if audience in AUDIENCE_CLASSIFICATIONS:
        return AUDIENCE_CLASSIFICATIONS[audience]
    valid = "', '".join(AUDIENCE_CLASSIFICATIONS)
    raise ClassificationError(
        f"Unknown audience '{audience}'. Expected one of '{valid}'."
    )


class MetadataPolicy:
    """
    The classification rules used to prepare a metadata export.

    Comment text defaults to public because cells and their review notes are
    part of the approved workbook body. Comment authors and custom properties
    default to internal because they commonly identify the people handling the
    workbook. Unclassified custom properties are withheld from customer
    exports.

    """

    def __init__(self) -> None:
        self.default = PUBLIC
        self.comments: Optional[str] = None
        self.comment_authors: Optional[str] = INTERNAL
        self.properties: Dict[str, str] = {}
        self.custom_properties: Dict[str, str] = {}
        self.custom_properties_default: Optional[str] = None
        self.anonymize_authors = True
        # An empty prefix produces Excel's native anonymous author: an empty
        # author element. A non-empty prefix produces "Anonymous 1", etc.
        self.anonymous_author_prefix = "Anonymous"

    def update(self, options: Optional[Mapping[str, Any]] = None) -> None:
        """Update the policy from a validated options dictionary."""

        if not options:
            return

        for key in options:
            if key not in VALID_POLICY_KEYS:
                raise ClassificationError(f"Unknown metadata policy option '{key}'.")

        if "default" in options:
            self.default = validate_classification(options["default"], "default")

        if "comments" in options:
            self.comments = validate_classification(
                options["comments"], "comments classification"
            )

        if "comment_authors" in options:
            self.comment_authors = validate_classification(
                options["comment_authors"], "comment author classification"
            )

        if "properties" in options:
            properties = options["properties"]
            if not isinstance(properties, Mapping):
                raise ClassificationError(
                    "The 'properties' policy option must be a mapping of "
                    "property name to classification."
                )
            for name, value in properties.items():
                self.properties[name] = validate_classification(
                    value, f"property '{name}' classification"
                )

        if "custom_properties" in options:
            custom_properties = options["custom_properties"]
            if isinstance(custom_properties, str):
                # A single classification is the default for all custom
                # properties that don't have an explicit classification.
                self.custom_properties_default = validate_classification(
                    custom_properties, "custom properties classification"
                )
            elif isinstance(custom_properties, Mapping):
                for name, value in custom_properties.items():
                    self.custom_properties[name] = validate_classification(
                        value, f"custom property '{name}' classification"
                    )
            else:
                raise ClassificationError(
                    "The 'custom_properties' policy option must be a "
                    "classification or a mapping of custom property name to "
                    "classification."
                )

        if "anonymize_authors" in options:
            if not isinstance(options["anonymize_authors"], bool):
                raise ClassificationError(
                    "The 'anonymize_authors' policy option must be a boolean."
                )
            self.anonymize_authors = options["anonymize_authors"]

        if "anonymous_author_prefix" in options:
            prefix = options["anonymous_author_prefix"]
            if not isinstance(prefix, str):
                raise ClassificationError(
                    "The 'anonymous_author_prefix' policy option must be a string."
                )
            self.anonymous_author_prefix = prefix

    def comment_classification(self, explicit: Optional[str]) -> str:
        """Return the effective classification for comment text."""

        if explicit is not None:
            return explicit
        if self.comments is not None:
            return self.comments
        return self.default

    def author_classification(self, explicit: Optional[str]) -> str:
        """Return the effective classification for a comment author."""

        if explicit is not None:
            return explicit
        if self.comment_authors is not None:
            return self.comment_authors
        return INTERNAL

    def property_classification(self, name: str, explicit: Optional[str]) -> str:
        """Return the effective classification for a core/app property."""

        if explicit is not None:
            return explicit
        if name in self.properties:
            return self.properties[name]
        if name in SENSITIVE_PROPERTIES:
            return INTERNAL
        return self.default

    def custom_property_classification(
        self, name: str, explicit: Optional[str]
    ) -> str:
        """Return the effective classification for a custom property."""

        if explicit is not None:
            return explicit
        if name in self.custom_properties:
            return self.custom_properties[name]
        if name in self.properties:
            return self.properties[name]
        if self.custom_properties_default is not None:
            return self.custom_properties_default
        return INTERNAL

    @staticmethod
    def allows(classification: str, audience_classification: str) -> bool:
        """Return whether a classified item is visible to an audience."""

        if audience_classification == INTERNAL:
            return True
        return classification == PUBLIC

    @staticmethod
    def anonymous_author_map(authors: Iterable[str], prefix: str) -> Dict[str, str]:
        """Build a stable pseudonym for each distinct non-empty author name."""

        anonymous = {}
        for index, author in enumerate(sorted(set(authors)), 1):
            if not author:
                continue
            if prefix:
                anonymous[author] = f"{prefix} {index}"
            else:
                anonymous[author] = ""
        return anonymous
