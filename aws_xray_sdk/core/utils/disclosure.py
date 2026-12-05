"""Uniform disclosure projection for trace fragments leaving the process.

A backend may emit a trace in two deliveries: a closed child subsegment can
be streamed out before its parent segment, and the parent segment is sent
when it closes.  An external collector is only allowed to see the marker
group explicitly approved by one :class:`DisclosureRule`, while the internal
records keep every annotation and metadata entry.

The rule projects a serialized Segment/Subsegment document into a new dict
at the emitter exit.  Projection is copy-on-write: the original
``Segment``/``Subsegment`` objects are never mutated, so application code and
internal readers still observe the complete records.  The same rule
instance applies to every delivery and recurses into nested
``subsegments``, which keeps the parent and the early child under one
disclosure policy while preserving the X-Ray document shape and the trace
association identifiers (``trace_id``, ``id`` and ``parent_id``).
"""

import copy
import json


#: Fields that keep a delivered fragment a valid, linkable X-Ray document.
#: The association identifiers are intentionally part of the default
#: disclosure set: hiding them would break the legal parent/child linkage
#: that the existing trace format already carries.
ASSOCIATION_FIELDS = frozenset(
    {
        'name',
        'id',
        'trace_id',
        'parent_id',
        'type',
        'namespace',
        'start_time',
        'end_time',
    }
)

#: Top-level document fields an external collector may receive by default.
#: Sections that can carry internal notes (``annotations`` is additionally
#: filtered key by key, and ``metadata``/``aws``/``http``/``cause``/``sql``
#: are not in this set).
DEFAULT_ALLOWED_FIELDS = ASSOCIATION_FIELDS


class DisclosureRule:
    """A single allow-list based disclosure policy.

    :param allowed_fields: Ordinary top-level X-Ray document keys that may
        be delivered. Defaults to :data:`DEFAULT_ALLOWED_FIELDS`, which
        retains identity, association and timing fields. The note sections
        ``annotations``, ``metadata`` and ``subsegments`` are handled by
        their dedicated policy parameters below and are not governed by
        this set.
    :param allowed_annotation_keys: The one group of annotation (marker)
        keys the external collector is permitted to see. All other
        annotations are removed from the projected document only; an empty
        set discloses no annotations.
    :param allowed_metadata_namespaces: Metadata namespaces that may be
        delivered. ``None`` (the default) discloses no metadata at all.
    """

    def __init__(self, allowed_fields=None, allowed_annotation_keys=(),
                 allowed_metadata_namespaces=None):
        self._allowed_fields = (
            frozenset(allowed_fields)
            if allowed_fields is not None
            else DEFAULT_ALLOWED_FIELDS
        )
        self._allowed_annotation_keys = frozenset(allowed_annotation_keys)
        if allowed_metadata_namespaces is None:
            self._allowed_metadata_namespaces = None
        else:
            self._allowed_metadata_namespaces = frozenset(
                allowed_metadata_namespaces
            )

    @classmethod
    def external_collector(cls, marker_keys, allowed_fields=None,
                           allowed_metadata_namespaces=None):
        """Build the rule for an external collector that may only read the
        supplied marker keys from ``annotations``."""
        return cls(
            allowed_fields=allowed_fields,
            allowed_annotation_keys=marker_keys,
            allowed_metadata_namespaces=allowed_metadata_namespaces,
        )

    @property
    def allowed_fields(self):
        return self._allowed_fields

    @property
    def allowed_annotation_keys(self):
        return self._allowed_annotation_keys

    @property
    def allowed_metadata_namespaces(self):
        return self._allowed_metadata_namespaces

    def permits_field(self, key):
        return key in self._allowed_fields

    def permits_annotation(self, key):
        return key in self._allowed_annotation_keys

    def project(self, document):
        """Return a new document containing only the disclosed content.

        Scalar/identity top-level keys are filtered through
        ``allowed_fields``. The mutable note sections have dedicated
        policies: ``annotations`` keeps only ``allowed_annotation_keys``,
        ``metadata`` keeps only ``allowed_metadata_namespaces``, and
        ``subsegments`` are projected recursively with the same rule so a
        parent delivered together with its children is filtered exactly
        like a standalone early child. The input mapping is never modified.
        """
        if not isinstance(document, dict):
            return copy.deepcopy(document)

        projected = {}
        for key, value in document.items():
            if key == 'annotations':
                kept_annotations = self._project_annotations(value)
                if kept_annotations:
                    projected[key] = kept_annotations
                continue

            if key == 'metadata':
                kept_metadata = self._project_metadata(value)
                if kept_metadata:
                    projected[key] = kept_metadata
                continue

            if key == 'subsegments':
                children = [self.project(child) for child in (value or [])]
                if children:
                    projected[key] = children
                continue

            if key not in self._allowed_fields:
                continue

            projected[key] = value

        return projected

    def project_entity(self, entity):
        """Project the serialized document of a Segment/Subsegment entity."""
        return self.project(entity.to_dict())

    def _project_annotations(self, annotations):
        if not annotations:
            return {}
        return {
            key: value
            for key, value in annotations.items()
            if key in self._allowed_annotation_keys
        }

    def _project_metadata(self, metadata):
        if not metadata or self._allowed_metadata_namespaces is None:
            return {}
        return {
            namespace: copy.deepcopy(section)
            for namespace, section in metadata.items()
            if namespace in self._allowed_metadata_namespaces
        }


class DisclosedEntity:
    """Entity-like carrier for a projected document.

    It implements the small emitter contract (``to_dict`` and
    ``serialize``) so a :class:`DisclosureRule` can be inserted in front of
    any existing emitter, including
    :class:`aws_xray_sdk.core.emitters.udp_emitter.UDPEmitter`.
    """

    def __init__(self, document):
        self._document = document

    def to_dict(self):
        return self._document

    def serialize(self):
        return json.dumps(self._document, default=str)
