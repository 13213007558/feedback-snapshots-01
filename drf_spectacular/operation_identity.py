"""
Comparable operation identity inventory and compatibility check.

Client code generators (e.g. OpenAPI Generator) derive stable method names
from the effective ``operationId`` of each operation. The human-readable
``summary``/title is *not* part of that contract. This module extracts a
comparable inventory of operation identities - real ``operationId``, API
version, and callback location - from a generated schema and checks two
inventories for changes that would break existing clients.

Callback operations live outside the request path (under ``callbacks``) and
are covered as first-class citizens, as postprocessing hooks may rewrite
them just like regular operations.
"""
import typing


class OperationIdentity(typing.NamedTuple):
    #: API version the operation belongs to (e.g. ``'v1'``). May be empty.
    version: str
    #: ``'operation'`` for path operations, ``'callback'`` for callback operations.
    kind: str
    #: stable location of the operation, e.g. ``'POST /v1/ping/'`` or
    #: ``'POST /v1/ping/ -> callback PingEvent {$request.body#/callbackUrl} POST'``.
    location: str
    #: effective ``operationId`` that client generators turn into method names.
    operation_id: str


#: inventory maps ``(version, location)`` to the identity found there
OperationInventory = typing.Dict[typing.Tuple[str, str], OperationIdentity]

_HTTP_METHODS = {'get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'}


def _resolve_version(version, schema, path, method, operation) -> str:
    if callable(version):
        return str(version(path=path, method=method, operation=operation))
    elif version is not None:
        return str(version)
    else:
        return str(schema.get('info', {}).get('version', ''))


def build_operation_inventory(schema, version=None) -> OperationInventory:
    """
    Build a comparable inventory of operation identities from a generated schema.

    Covers regular path operations as well as callback operations declared via
    ``callbacks`` (which are detached from the request path). The inventory is
    keyed by ``(version, location)`` and deliberately ignores human-readable
    titles (``summary``), as those are not part of the client contract.

    :param version: explicit version string applied to all operations, or a
        callable ``(path, method, operation) -> str`` deriving per-operation
        versions. Defaults to the schema's ``info.version``.
    """
    inventory: OperationInventory = {}
    for path, path_item in schema.get('paths', {}).items():
        for method, operation in path_item.items():
            if method not in _HTTP_METHODS or not isinstance(operation, dict):
                continue
            op_version = _resolve_version(version, schema, path, method, operation)
            location = f'{method.upper()} {path}'
            inventory[op_version, location] = OperationIdentity(
                version=op_version,
                kind='operation',
                location=location,
                operation_id=operation.get('operationId', ''),
            )
            for name, expressions in operation.get('callbacks', {}).items():
                for expression, callback_path_item in expressions.items():
                    for cb_method, cb_operation in callback_path_item.items():
                        if cb_method not in _HTTP_METHODS or not isinstance(cb_operation, dict):
                            continue
                        cb_version = _resolve_version(
                            version, schema, path, cb_method, cb_operation
                        )
                        cb_location = (
                            f'{location} -> callback {name} {expression} {cb_method.upper()}'
                        )
                        inventory[cb_version, cb_location] = OperationIdentity(
                            version=cb_version,
                            kind='callback',
                            location=cb_location,
                            operation_id=cb_operation.get('operationId', ''),
                        )
    return inventory


def client_operation_names(inventory: OperationInventory) -> typing.List[str]:
    """ Operation names a client generator would derive from the inventory. """
    return sorted(identity.operation_id for identity in inventory.values())


class InventoryCompatibility:
    """ Result of :func:`check_inventory_compatibility`. """

    def __init__(self, removed, renamed, added):
        #: identities present before but gone afterwards (breaking)
        self.removed: typing.List[OperationIdentity] = removed
        #: ``(before, after)`` identity pairs at the same version and location
        #: whose effective ``operationId`` changed (breaking: renames the
        #: method existing clients call)
        self.renamed: typing.List[typing.Tuple[OperationIdentity, OperationIdentity]] = renamed
        #: newly introduced identities (compatible)
        self.added: typing.List[OperationIdentity] = added

    @property
    def is_compatible(self) -> bool:
        """ True when no existing client is broken by the change. """
        return not self.removed and not self.renamed

    def __bool__(self) -> bool:
        return self.is_compatible

    def __str__(self) -> str:
        if self.is_compatible:
            return f'compatible ({len(self.added)} operation(s) added)'
        lines = []
        for identity in self.removed:
            lines.append(
                f'removed {identity.kind} {identity.operation_id!r} at '
                f'{identity.location} (version {identity.version!r})'
            )
        for before, after in self.renamed:
            lines.append(
                f'operationId changed {before.operation_id!r} -> '
                f'{after.operation_id!r} at {before.location} (version {before.version!r})'
            )
        return 'breaking changes:\n' + '\n'.join(lines)


def check_inventory_compatibility(
    before: OperationInventory, after: OperationInventory,
) -> InventoryCompatibility:
    """
    Compare two operation identity inventories for client compatibility.

    Identities are matched by ``(version, location)``. A match with a differing
    ``operationId`` is a rename (breaking), a missing match is a removal
    (breaking), and an unmatched new entry is an addition (compatible). Title
    (``summary``) changes are not part of the identity and never affect the
    result.
    """
    removed = [before[key] for key in sorted(before.keys() - after.keys())]
    renamed = [
        (before[key], after[key])
        for key in sorted(before.keys() & after.keys())
        if before[key].operation_id != after[key].operation_id
    ]
    added = [after[key] for key in sorted(after.keys() - before.keys())]
    return InventoryCompatibility(removed, renamed, added)
