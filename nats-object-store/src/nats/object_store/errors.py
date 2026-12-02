"""Object store errors."""

from __future__ import annotations


class ObjectStoreError(Exception):
    """Base error for object store operations."""

    pass


class InvalidBucketNameError(ObjectStoreError):
    """Bucket name is invalid."""

    pass


class InvalidObjectNameError(ObjectStoreError):
    """Object name is invalid."""

    pass


class BucketNotFoundError(ObjectStoreError):
    """Bucket does not exist."""

    pass


class BucketExistsError(ObjectStoreError):
    """Bucket already exists."""

    pass


class ObjectNotFoundError(ObjectStoreError):
    """Object does not exist or has been deleted."""

    pass


class ObjectAlreadyExistsError(ObjectStoreError):
    """An object with the same name already exists (revision conflict)."""

    pass


class BadObjectMetaError(ObjectStoreError):
    """Stored object metadata cannot be parsed."""

    pass


class DigestMismatchError(ObjectStoreError):
    """Read-back data does not match the digest recorded in metadata."""

    pass


class UploadConflictError(ObjectStoreError):
    """A staged upload lost the expected-revision race against a newer version.

    Its uncommitted chunks have already been cleaned up by the time this error
    is raised.
    """

    pass
