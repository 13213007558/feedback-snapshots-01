#!/usr/bin/env python
#    This file is part of python-evtx.
#
#   Copyright 2026 Willi Ballenthin <william.ballenthin@mandiant.com>
#                    while at Mandiant <http://www.mandiant.com>
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
"""
Optional XML path projection for rendered EVTX event XML.

The archiver that consumes python-evtx output often accepts only a fixed set
of fields.  This module projects a fully rendered (template-substituted)
event document down to the XML paths the archiver cares about.

Selection is namespace aware: rules are matched against the *expanded*
names of elements and attributes, i.e. the ``(namespace-URI, local-name)``
pair produced by a standards compliant XML parser.  A path step may be
written as:

* a bare local name, ``EventRecordID`` -- matches that local name in any
  namespace (including the default/no namespace);
* a Clark notation expanded name,
  ``{http://schemas.microsoft.com/win/2004/08/events/event}EventRecordID``
  -- matches exactly that namespace;
* a prefixed name, ``ev:Event``, when the prefix is bound by the document
  (or supplied via ``namespaces``);
* ``*`` for any local name and ``{uri}*`` for any local name in a
  namespace;
* a trailing ``@Attribute`` step selects an attribute;
* simple attribute predicates such as ``Data[@Name='param1']``;
* ``//`` (or a ``**`` step) matches across any number of intermediate
  levels.

A projection always keeps the document root, every necessary ancestor of a
selected node, the namespace declarations required to keep expanded names
stable, and the original document order of every retained node.  Matching
is additive across paths and never de-duplicates siblings, so repeated
matching children (for example several ``<Data>`` elements) survive in
their original order.

The projection operates on a freshly parsed copy of the rendered XML.  It
never mutates the BinXML node tree or any chunk/template cache, so exporting
a projected record and then the full record (or projecting two records that
share a BinXML template) cannot influence each other.  When no paths are
supplied the caller keeps the complete rendering.
"""

from __future__ import absolute_import

import copy
import io
import re
import xml.etree.ElementTree as ET
from functools import lru_cache

__all__ = [
    "ProjectionError",
    "NameSpec",
    "PathRule",
    "ANY_DEPTH",
    "parse_path",
    "compile_paths",
    "collect_namespaces",
    "project_xml",
    "project_element",
    "project_record",
    "extract_event_identity",
]


class ProjectionError(ValueError):
    """Raised when a projection path expression is invalid."""


# Sentinel used internally for a ``//`` / ``**`` variable-depth step.
ANY_DEPTH = object()

_CLARK_NAME_RE = re.compile(r"^\{([^{}]*)\}(.+)$")
_PREDICATE_RE = re.compile(r"^(.*)\[([^\[\]]*)\]$")
_PREDICATE_ITEM_RE = re.compile(r"^\s*(@?[A-Za-z_][\w.\-:{}]*)\s*(!?=)\s*(?:'([^']*)'|\"([^\"]*)\"|(\S+))\s*$")


class NameSpec(object):
    """
    A single element/attribute name matcher.

    ``uri`` is:

    * ``None`` to match the local name in *any* namespace;
    * ``""`` to match only a name with no namespace;
    * a concrete namespace URI to match that expanded name exactly.
    """

    __slots__ = ("uri", "local", "predicates", "attribute")

    def __init__(self, uri, local, predicates=(), attribute=False):
        self.uri = uri
        self.local = local
        self.predicates = tuple(predicates)
        self.attribute = attribute

    def matches(self, uri, local):
        if self.local != "*" and self.local != local:
            return False
        if self.uri is None:
            return True
        return self.uri == uri

    def is_any_depth(self):
        return self.uri is None and self.local == "**"

    def __repr__(self):
        if self.uri is None:
            name = self.local
        elif self.uri == "":
            name = self.local
        else:
            name = "{%s}%s" % (self.uri, self.local)
        prefix = "@" if self.attribute else ""
        return "NameSpec(%s%s)" % (prefix, name)


def split_tag(tag):
    """
    Split an ElementTree expanded tag (Clark notation) into ``(uri, local)``.

    Names without a namespace are returned with an empty URI string.
    """
    if tag.startswith("{"):
        uri, local = tag[1:].split("}", 1)
        return uri, local
    return "", tag


def collect_namespaces(data):
    """
    Collect the ``prefix -> namespace URI`` declarations of an XML document.

    The default namespace is stored under the empty string prefix.
    """
    nsmap = {}
    try:
        for _event, kwargs in ET.iterparse(io.BytesIO(data), events=("start-ns",)):
            prefix, uri = kwargs
            nsmap[prefix or ""] = uri
    except ET.ParseError:
        # The caller's ET.fromstring() raises the authoritative parse error.
        pass
    return nsmap


def _parse_name_token(token, namespaces):
    match = _CLARK_NAME_RE.match(token)
    if match:
        uri, local = match.group(1), match.group(2)
        if not local:
            raise ProjectionError("invalid expanded name in path: %r" % (token,))
        return NameSpec(uri, local)

    if ":" in token:
        prefix, local = token.split(":", 1)
        if namespaces and prefix in namespaces:
            return NameSpec(namespaces[prefix], local)
        raise ProjectionError("path uses namespace prefix %r but no binding is available: %r" % (prefix, token))

    if token == "":
        raise ProjectionError("empty name step in path")
    return NameSpec(None, token)


def _parse_predicate(body, namespaces):
    match = _PREDICATE_ITEM_RE.match(body)
    if not match:
        raise ProjectionError("unsupported path predicate: %r" % (body,))
    name_token, operator, single, double, bare = match.groups()
    value = single if single is not None else (double if double is not None else bare)
    if name_token.startswith("@"):
        name_token = name_token[1:]
    name_spec = _parse_name_token(name_token, namespaces)
    if operator not in ("=", "!="):
        raise ProjectionError("unsupported predicate operator: %r" % (operator,))
    return (name_spec, operator, value)


def _parse_segment(raw, namespaces):
    predicates = []
    name_part = raw
    while True:
        match = _PREDICATE_RE.match(name_part)
        if not match:
            break
        name_part, predicate_body = match.groups()
        predicates.append(_parse_predicate(predicate_body, namespaces))
    predicates = tuple(reversed(predicates))

    attribute = name_part.startswith("@")
    if attribute:
        name_part = name_part[1:]
    if name_part == "**":
        spec = NameSpec(None, "**", predicates=predicates, attribute=attribute)
    else:
        spec = _parse_name_token(name_part, namespaces)
        spec.predicates = predicates
        spec.attribute = attribute
    return spec


def _split_path_expression(expression):
    """
    Split a path expression on ``/`` while respecting Clark braces and quotes.

    Leading/trailing slashes are ignored; an internal ``//`` yields an empty
    segment that the compiler turns into a variable-depth step.
    """
    text = expression.strip()
    if text.startswith("/"):
        text = text[1:]
    if text.endswith("/"):
        text = text[:-1]

    segments = []
    buffer = []
    brace_depth = 0
    quote = None
    for char in text:
        if quote is not None:
            buffer.append(char)
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            buffer.append(char)
        elif char == "{":
            brace_depth += 1
            buffer.append(char)
        elif char == "}":
            brace_depth = max(0, brace_depth - 1)
            buffer.append(char)
        elif char == "/" and brace_depth == 0:
            segments.append("".join(buffer).strip())
            buffer = []
        else:
            buffer.append(char)
    if buffer or segments:
        segments.append("".join(buffer).strip())
    return segments


class PathRule(object):
    """
    A compiled XML path selection rule.

    ``elements`` is the ordered sequence of element name steps (the last one
    is the selected element).  ``attributes`` holds the trailing ``@attr``
    steps, when the rule selects attributes instead of/in addition to the
    terminal element.
    """

    def __init__(self, elements, attributes=()):
        self.elements = tuple(elements)
        self.attributes = tuple(attributes)

    @classmethod
    def parse(cls, expression, namespaces=None):
        if isinstance(expression, PathRule):
            return expression
        if not isinstance(expression, str):
            raise ProjectionError("path rule must be a string, got %r" % (type(expression),))

        segments = _split_path_expression(expression)
        if not segments:
            raise ProjectionError("empty path expression: %r" % (expression,))

        elements = []
        attributes = []
        for segment in segments:
            if segment == "":
                elements.append(NameSpec(None, "**"))
                continue
            spec = _parse_segment(segment, namespaces)
            if spec.attribute:
                attributes.append(spec)
            else:
                elements.append(spec)

        if not elements:
            raise ProjectionError("path %r has no element step" % (expression,))
        return cls(elements, attributes)

    def __repr__(self):
        return "PathRule(elements=%r, attributes=%r)" % (self.elements, self.attributes)


def parse_path(path, namespaces=None):
    """
    Compile a single path expression into a :class:`PathRule`.

    Args:
      path (str): the XML path expression.
      namespaces (dict): optional ``prefix -> namespace URI`` bindings used
        to resolve prefixed name steps.
    """
    return PathRule.parse(path, namespaces)


def _coerce_spec(spec, namespaces):
    if isinstance(spec, NameSpec):
        return spec
    if isinstance(spec, str):
        return _parse_segment(spec, namespaces)
    if isinstance(spec, (tuple, list)) and len(spec) == 2:
        uri, local = spec
        return NameSpec(uri, local)
    raise ProjectionError("unsupported path step specification: %r" % (spec,))


def compile_paths(paths, namespaces=None):
    """
    Compile one or more path specifications into :class:`PathRule` objects.

    Accepted forms:

    * a single path string, e.g. ``"Event/System/EventRecordID"``;
    * a list of path strings (multiple selections, unioned);
    * a tuple of segment specs describing one path,
      e.g. ``("Event", "System", "EventRecordID")``;
    * a list containing such segment sequences;
    * :class:`PathRule` instances.

    ``None`` yields no rules (callers use this to mean "no projection").
    """
    if paths is None:
        return []
    if isinstance(paths, PathRule):
        return [paths]
    if isinstance(paths, str):
        return [PathRule.parse(paths, namespaces)]
    if isinstance(paths, tuple):
        return [PathRule([_coerce_spec(step, namespaces) for step in paths])]

    rules = []
    for spec in paths:
        if isinstance(spec, PathRule):
            rules.append(spec)
        elif isinstance(spec, str):
            rules.append(PathRule.parse(spec, namespaces))
        elif isinstance(spec, (list, tuple)):
            rules.append(PathRule([_coerce_spec(step, namespaces) for step in spec]))
        else:
            raise ProjectionError("unsupported path specification: %r" % (spec,))
    return rules


def _align_pattern(elements, chain):
    """
    Align a rule's element steps to a root-to-node expanded-name chain.

    Paths identify the terminal node, so a rule matches a *suffix* of the
    chain (this makes ``System/EventRecordID`` and
    ``Event/System/EventRecordID`` equivalent).  Variable-depth ``**``
    steps are supported.

    Returns a tuple of ``(pattern_index, chain_index)`` pairs for the
    concrete steps, or ``None`` when there is no match.
    """
    pattern = list(elements)
    reversed_pattern = pattern[::-1]
    reversed_chain = chain[::-1]

    @lru_cache(maxsize=None)
    def recurse(pattern_index, chain_index):
        if pattern_index == len(reversed_pattern):
            return ()
        if chain_index == len(reversed_chain):
            return None

        token = reversed_pattern[pattern_index]
        if token is ANY_DEPTH or token.is_any_depth():
            zero_width = recurse(pattern_index + 1, chain_index)
            if zero_width is not None:
                return zero_width
            consumed = recurse(pattern_index, chain_index + 1)
            if consumed is not None:
                return consumed
            return None

        uri, local = reversed_chain[chain_index]
        if token.matches(uri, local):
            remainder = recurse(pattern_index + 1, chain_index + 1)
            if remainder is not None:
                original_pattern_index = len(pattern) - 1 - pattern_index
                original_chain_index = len(chain) - 1 - chain_index
                return ((original_pattern_index, original_chain_index),) + remainder
        return None

    return recurse(0, 0)


def _predicates_hold(predicates, element):
    for name_spec, operator, expected in predicates:
        actual = None
        for key, value in element.attrib.items():
            uri, local = split_tag(key)
            if name_spec.matches(uri, local):
                actual = value
                break
        if actual is None:
            return False
        if operator == "=" and actual != expected:
            return False
        if operator != "=" and actual == expected:
            return False
    return True


def _attribute_key_allowed(specs, key):
    uri, local = split_tag(key)
    return any(spec.matches(uri, local) for spec in specs)


def apply_projection(root, rules):
    """
    Project the given parsed XML tree in place according to ``rules``.

    The tree is pruned to the union of the selected paths plus the necessary
    ancestor skeleton.  Document order and repeated siblings are preserved.
    """
    chain_names = {}
    chain_nodes = {}

    stack = [(root, (), ())]
    while stack:
        element, names, nodes = stack.pop()
        uri, local = split_tag(element.tag)
        next_names = names + ((uri, local),)
        next_nodes = nodes + (element,)
        chain_names[element] = next_names
        chain_nodes[element] = next_nodes
        for child in element:
            stack.append((child, next_names, next_nodes))

    whole_elements = set()
    selected_attributes = {}

    for element, chain in chain_names.items():
        for rule in rules:
            alignment = _align_pattern(rule.elements, chain)
            if alignment is None:
                continue

            predicates_ok = True
            for pattern_index, chain_index in alignment:
                step = rule.elements[pattern_index]
                if step.predicates and not _predicates_hold(step.predicates, chain_nodes[element][chain_index]):
                    predicates_ok = False
                    break
            if not predicates_ok:
                continue

            if rule.attributes:
                for attribute_spec in rule.attributes:
                    if _predicates_hold(attribute_spec.predicates, element):
                        selected_attributes.setdefault(element, []).append(attribute_spec)
            else:
                whole_elements.add(element)

    def prune(element):
        if element in whole_elements:
            # An element selected by an element path keeps its entire subtree.
            return True

        attribute_specs = selected_attributes.get(element)
        if attribute_specs is not None:
            for key in list(element.attrib):
                if not _attribute_key_allowed(attribute_specs, key):
                    del element.attrib[key]
        else:
            # Pure skeleton node: attributes are not part of any selected path.
            element.attrib.clear()

        retained_descendant = False
        for child in list(element):
            if prune(child):
                retained_descendant = True
            else:
                element.remove(child)

        if element.attrib:
            return True
        return retained_descendant

    prune(root)
    return root


def _used_namespace_uris(root):
    """Return the namespace URIs actually referenced by the pruned tree."""
    uris = set()
    for element in root.iter():
        tag = element.tag
        if isinstance(tag, str) and tag.startswith("{"):
            uris.add(tag[1:].split("}", 1)[0])
        for key in element.attrib:
            if key.startswith("{"):
                uris.add(key[1:].split("}", 1)[0])
    return uris


def _serialize(root, nsmap):
    # Register namespace prefixes for the duration of serialization so the
    # projected document keeps familiar prefixes and, when the root is in a
    # namespace, its default xmlns.  Only namespaces still used by the pruned
    # tree are registered; nested default-namespace redeclarations in the
    # source are normalized to explicit prefixes by ElementTree.  The global
    # namespace map is restored afterwards so unrelated callers are unaffected.
    saved_namespace_map = dict(getattr(ET, "_namespace_map", {}))
    try:
        used_uris = _used_namespace_uris(root)
        for prefix, uri in nsmap.items():
            if prefix and uri in used_uris:
                try:
                    ET.register_namespace(prefix, uri)
                except ValueError:
                    # Prefixes matching the serializer's reserved ``nsN`` form
                    # are assigned automatically; output stays well formed.
                    pass

        root_uri = ""
        if isinstance(root.tag, str) and root.tag.startswith("{"):
            root_uri = root.tag[1:].split("}", 1)[0]
        if root_uri and root_uri in used_uris:
            try:
                ET.register_namespace("", root_uri)
            except ValueError:
                pass

        return ET.tostring(root, encoding="unicode", short_empty_elements=False)
    finally:
        if hasattr(ET, "_namespace_map"):
            ET._namespace_map.clear()
            ET._namespace_map.update(saved_namespace_map)


def _coerce_xml(xml):
    if isinstance(xml, ET.ElementTree):
        return copy.deepcopy(xml.getroot()), {}
    if isinstance(xml, ET.Element):
        return copy.deepcopy(xml), {}
    if hasattr(xml, "getroot") and hasattr(xml, "parse"):
        # An lxml ElementTree-like object; serialize through its own backend.
        from lxml import etree as lxml_etree

        data = lxml_etree.tostring(xml)
        nsmap = collect_namespaces(data)
        return ET.fromstring(data), nsmap
    if hasattr(xml, "tag") and hasattr(xml, "attrib"):
        # An lxml Element-like object (lxml is an optional dependency).
        from lxml import etree as lxml_etree

        data = lxml_etree.tostring(xml)
        nsmap = collect_namespaces(data)
        return ET.fromstring(data), nsmap
    if isinstance(xml, str):
        data = xml.encode("utf-8")
    elif isinstance(xml, (bytes, bytearray)):
        data = bytes(xml)
    else:
        raise ProjectionError("xml must be str, bytes, or an ElementTree element")
    nsmap = collect_namespaces(data)
    return ET.fromstring(data), nsmap


def project_element(element, paths, namespaces=None):
    """
    Project an :class:`xml.etree.ElementTree.Element` tree.

    The input tree is copied before pruning, so the caller's tree is never
    mutated.  Returns the projected root ``Element``.  Use
    :func:`project_xml` for serialized output with original prefixes.
    """
    root = copy.deepcopy(element)
    rules = compile_paths(paths, namespaces)
    apply_projection(root, rules)
    return root


def project_xml(xml, paths, namespaces=None, include_declaration=False):
    """
    Project rendered event XML (a ``str``/``bytes`` document or an Element).

    Args:
      xml: the full rendered XML document, as produced by
        :meth:`Evtx.Record.xml` /
        :func:`Evtx.Views.evtx_record_xml_view`.
      paths: a path expression, a list of path expressions, or a compiled
        rule (see :func:`compile_paths`).  ``None`` returns the input
        unchanged (the default full export).
      namespaces (dict): optional extra ``prefix -> URI`` bindings.
      include_declaration (bool): prepend an XML declaration to the result.

    Returns:
      str: the projected, re-parseable XML document fragment.
    """
    if paths is None:
        if isinstance(xml, (str, bytes, bytearray)):
            return xml if isinstance(xml, str) else xml.decode("utf-8")
        return ET.tostring(_coerce_xml(xml)[0], encoding="unicode", short_empty_elements=False)

    if isinstance(xml, (ET.ElementTree, ET.Element)):
        root = _coerce_xml(xml)[0]
        nsmap = dict(namespaces or {})
    else:
        root, document_nsmap = _coerce_xml(xml)
        nsmap = dict(document_nsmap)
        if namespaces:
            nsmap.update(namespaces)

    rules = compile_paths(paths, nsmap)
    apply_projection(root, rules)
    rendered = _serialize(root, nsmap)
    if include_declaration:
        rendered = '<?xml version="1.0" encoding="utf-8"?>\n' + rendered
    return rendered


def project_record(record, paths):
    """
    Render an :class:`Evtx.Record` and project the resulting event XML.

    This is a convenience wrapper around ``record.xml(paths=...)``.
    """
    return project_xml(record.xml(), paths)


def extract_event_identity(xml):
    """
    Extract the identity fields that reconcile an XML export with its source
    EVTX record.

    The EVTX record identity is ``Event/System/EventRecordID`` (which equals
    the parsed ``Record.record_num()``); ``Provider/@Name`` is included as
    supporting provenance.  Namespace aware local-name matching is used.

    Returns:
      dict: ``{"event_record_id": str|None, "record_number": int|None,
      "provider_name": str|None}``.
    """
    if isinstance(xml, (bytes, bytearray)):
        root = ET.fromstring(bytes(xml))
    elif isinstance(xml, str):
        root = ET.fromstring(xml.encode("utf-8"))
    else:
        root = xml

    identity = {"event_record_id": None, "record_number": None, "provider_name": None}
    for element in root.iter():
        _uri, local = split_tag(element.tag)
        if local == "EventRecordID" and identity["event_record_id"] is None:
            text = (element.text or "").strip()
            if text:
                identity["event_record_id"] = text
                try:
                    identity["record_number"] = int(text)
                except ValueError:
                    identity["record_number"] = None
        elif local == "Provider" and identity["provider_name"] is None:
            name = element.attrib.get("Name")
            if name is not None:
                identity["provider_name"] = name
    return identity
