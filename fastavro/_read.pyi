from __future__ import annotations
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    IO,
    Optional,
    Union,
    Tuple,
    Generic,
    TypeVar,
)
from .io.json_decoder import AvroJSONDecoder
from .types import AvroMessage, Schema
from ._read_common import AvroBlockError

T = TypeVar("T")

class file_reader(Generic[T]):
    decoder: Union[IO, AvroJSONDecoder]
    return_record_name: bool
    metadata: Dict[str, str]
    codec: str
    reader_schema: Optional[Schema]
    writer_schema: Schema
    _header: Dict[str, Any]
    def __init__(
        self,
        fo_or_decoder: Union[IO, AvroJSONDecoder],
        reader_schema: Optional[Schema] = ...,
        options: Dict = ...,
    ): ...
    def __iter__(self) -> Iterator[T]: ...
    def __next__(self) -> T: ...
    def scan(self, sources: Any = ..., reader_schema: Optional[Schema] = ..., *, on_error: str = ...) -> Iterator[ScanItem]: ...
    def scan_containers(self, sources: Any = ..., reader_schema: Optional[Schema] = ..., **kwargs: Any) -> Iterator[ScanItem]: ...
    next_container_offset: Optional[int]
    resume_offset: Optional[int]

class reader(file_reader[AvroMessage]):
    def __init__(
        self,
        fo: Union[IO, AvroJSONDecoder],
        reader_schema: Optional[Schema] = ...,
        return_record_name: bool = ...,
        return_record_name_override: bool = ...,
        handle_unicode_errors: str = ...,
        return_named_type: bool = ...,
        return_named_type_override: bool = ...,
    ): ...

class block_reader(file_reader[Block]):
    def __init__(
        self,
        fo: IO,
        reader_schema: Optional[Schema] = ...,
        return_record_name: bool = ...,
        return_record_name_override: bool = ...,
        handle_unicode_errors: str = ...,
        return_named_type: bool = ...,
        return_named_type_override: bool = ...,
    ): ...

class Block:
    num_records: int
    writer_schema: Dict
    reader_schema: Dict
    offset: int
    size: int
    def __init__(
        self,
        bytes_: bytes,
        num_records: int,
        codec: str,
        reader_schema: Dict,
        writer_schema: Dict,
        offset: int,
        size: int,
        options: Dict,
    ): ...
    def __iter__(self) -> Iterator[AvroMessage]: ...
    def __str__(self) -> str: ...

def schemaless_reader(
    fo: IO,
    writer_schema: Schema,
    reader_schema: Optional[Schema] = ...,
    return_record_name: bool = ...,
    return_record_name_override: bool = ...,
    handle_unicode_errors: str = ...,
    return_named_type: bool = ...,
    return_named_type_override: bool = ...,
) -> AvroMessage: ...
def is_avro(path_or_buffer: Union[str, IO]) -> bool: ...

class ScanItem:
    container_index: int
    source: Any
    record: Optional[AvroMessage]
    failure: Optional[AvroBlockError]
    kind: str

class VerifiedBlock:
    index: int
    offset: Optional[int]
    size: Optional[int]
    num_records: int
    content: IO

def scan_containers(
    reader_factory: Callable,
    sources: Union[str, IO, Iterable[Union[str, IO]]],
    reader_schema: Optional[Schema] = ...,
    *,
    reader_kwargs: Optional[Dict] = ...,
    on_error: str = ...,
) -> Iterator[ScanItem]: ...

BLOCK_READERS: Dict[str, Callable]
