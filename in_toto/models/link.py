# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  link.py

<Author>
  Lukas Puehringer <lukas.puehringer@nyu.edu>
  Santiago Torres <santiago@nyu.edu>

<Started>
  Sep 23, 2016

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Provides a class for link metadata which is information gathered when a
  step of the supply chain is performed.
"""

import re

import attr
import securesystemslib.formats

from in_toto.formats import _check_hash_dict
from in_toto.models.common import Signable

FILENAME_FORMAT = "{step_name}.{keyid:.8}.link"
FILENAME_FORMAT_SHORT = "{step_name}.link"
UNFINISHED_FILENAME_FORMAT = ".{step_name}.{keyid:.8}.link-unfinished"
UNFINISHED_FILENAME_FORMAT_GLOB = ".{step_name}.{pattern}.link-unfinished"

# Delivery usage labels carried by link metadata. They allow a review
# directory to keep formal deliveries and repeated same-named rehearsal
# (mock/drill) records apart during candidate selection.
USAGE_FORMAL = "formal"
USAGE_DRILL = "drill"

# Usage labels are open-ended policy tokens but restricted to a conservative
# filename/JSON-safe alphabet so they can be used in logs and archive names.
USAGE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")


@attr.s(repr=False, init=False)
class Link(Signable):
    """Evidence for a performed step or inspection of the supply chain.

    A Link object is usually contained in a generic Metablock object for signing,
    serialization and I/O capabilities.

    Attributes:
      name: A unique name used to identify the related step or inspection in an
          in-toto layout.

      command: A list of command and command arguments that report how the
          corresponding step is performed.

      materials: A dictionary of the artifacts *used* by the step, i.e::

              {
                "<material path>": {
                  "<hash algorithm name>": "<hash digest of material>",
                  ...
                },
                ...
              }

      products: A dictionary of the artifacts *produced* by the step, i.e::

              {
                "<product path>": {
                  "<hash algorithm name>": "<hash digest of product>",
                  ...
                },
                ...
              }

      byproducts: An opaque dictionary that lists byproducts of the link command
          execution. It should have at least the following entries
          "stdout" (str), "stderr" (str) and "return-value" (int).

      environment: An opaque dictionary that lists information about the
          execution environment of the link command. eg.::

              {
                "variables": "<list of env var KEY=value pairs>",
                "filesystem": "<filesystem info>",
                "workdir": "<CWD when executing link command>"
              }

      usage: An optional delivery usage label, e.g. "formal" for a record
          produced by the formal release pipeline or "drill" for a local
          in-toto-mock rehearsal of the same step. It is used by explicit
          usage policies when selecting among same-named candidates in a
          review directory. Links created before this field existed carry no
          usage (None) and remain verifiable through the regular entry point.

    """

    _type = attr.ib()
    name = attr.ib()
    materials = attr.ib()
    products = attr.ib()
    byproducts = attr.ib()
    command = attr.ib()
    environment = attr.ib()
    usage = attr.ib()

    def __init__(self, **kwargs):
        super().__init__()

        self._type = "link"
        self.name = kwargs.get("name")
        self.materials = kwargs.get("materials", {})
        self.products = kwargs.get("products", {})
        self.byproducts = kwargs.get("byproducts", {})
        self.command = kwargs.get("command", [])
        self.environment = kwargs.get("environment", {})
        self.usage = kwargs.get("usage")

        self.validate()

    @property
    def signable_bytes(self):
        """Canonical JSON bytes signed for this link.

        The optional ``usage`` field is omitted when it is unset so that
        legacy link metadata produced before the field was introduced keeps
        its original signed byte representation and its signatures continue
        to verify with the current validation entry point.
        """
        data = attr.asdict(self)
        if data.get("usage") is None:
            data.pop("usage", None)

        return securesystemslib.formats.encode_canonical(data).encode("UTF-8")

    @property
    def type_(self):
        """The string "link" to identify the in-toto metadata type."""
        # NOTE: We expose the type_ property in the API documentation instead of
        # _type to protect it against modification.
        # NOTE: Trailing underscore is used by convention (pep8) to avoid conflict
        # with Python's type keyword.
        return self._type

    @staticmethod
    def read(data):
        """Creates a Link object from its dictionary representation.

        Arguments:
          data: A dictionary with link metadata fields.

        Raises:
          securesystemslib.exceptions.FormatError: Passed data is invalid.

        Returns:
          The created Link object.

        """
        return Link(**data)

    def _validate_type(self):
        """Private method to check that `_type` is set to "link"."""
        if self._type != "link":
            raise securesystemslib.exceptions.FormatError(
                f"Invalid Link: field `_type` must be set to 'link', got: {self._type}"
            )

    def _validate_materials(self):
        """Private method to check that `materials` is a `dict` of `HASHDICTs`."""
        if not isinstance(self.materials, dict):
            raise securesystemslib.exceptions.FormatError(
                f"Invalid Link: field `materials` must be of type dict, got: {type(self.materials)}"
            )

        for material in list(self.materials.values()):
            _check_hash_dict(material)

    def _validate_products(self):
        """Private method to check that `products` is a `dict` of `HASHDICTs`."""
        if not isinstance(self.products, dict):
            raise securesystemslib.exceptions.FormatError(
                f"Invalid Link: field `products` must be of type dict, got: {type(self.products)}"
            )

        for product in list(self.products.values()):
            _check_hash_dict(product)

    def _validate_byproducts(self):
        """Private method to check that `byproducts` is a `dict`."""
        if not isinstance(self.byproducts, dict):
            raise securesystemslib.exceptions.FormatError(
                f"Invalid Link: field `byproducts` must be of type dict, got: {type(self.byproducts)}"
            )

    def _validate_command(self):
        """Private method to check that `command` is a `list`."""
        if not isinstance(self.command, list):
            raise securesystemslib.exceptions.FormatError(
                f"Invalid Link: field `command` must be of type list, got: {type(self.command)}"
            )

    def _validate_environment(self):
        """Private method to check that `environment` is a `dict`."""
        if not isinstance(self.environment, dict):
            raise securesystemslib.exceptions.FormatError(
                f"Invalid Link: field `environment` must be of type dict, got: {type(self.environment)}"
            )

    def _validate_usage(self):
        """Private method to check the optional delivery usage label."""
        if self.usage is None:
            return

        if not isinstance(self.usage, str) or not USAGE_PATTERN.match(
            self.usage
        ):
            raise securesystemslib.exceptions.FormatError(
                "Invalid Link: field `usage` must be None or a non-empty label"
                f" matching '{USAGE_PATTERN.pattern}', got: {self.usage!r}"
            )
