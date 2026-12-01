import os
from typing import TYPE_CHECKING, Any, Dict, List, Match, Optional, Sequence, Union

from ._base import BaseDirective, DirectivePlugin

if TYPE_CHECKING:
    from ..block_parser import BlockParser
    from ..core import BlockState
    from ..markdown import Markdown
    from ..renderers.html import HTMLRenderer

#: Per-document allowlist of directories, carried in ``BlockState.env``.
INCLUDE_ALLOWED_DIRS_ENV = "__include_allowed_dirs__"
#: Per-document reader override (countable local reader), in ``BlockState.env``.
INCLUDE_READER_ENV = "__include_reader__"
_INCLUDE_STACK_ENV = "__include_stack__"

PathLike = Union[str, "os.PathLike[str]"]


def _normalize_allowed_dirs(directories: Optional[Sequence[PathLike]]) -> Optional[List[str]]:
    """Resolve and de-duplicate the directories an include policy allows."""
    if not directories:
        return None
    allowed: List[str] = []
    for directory in directories:
        real_directory = os.path.realpath(os.fspath(directory))
        if real_directory not in allowed:
            allowed.append(real_directory)
    return allowed


def _is_within_directory(path: str, directory: str) -> bool:
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:
        # Different drives (Windows) or an empty path component.
        return False


def _read_bytes(reader: Optional[Any], path: str) -> bytes:
    """Read an included file through the injected reader or the local disk.

    A reader may be a callable ``reader(path) -> bytes | str`` or an object
    exposing ``read(path)``; ``None`` uses the default filesystem reader.
    """
    if reader is None:
        with open(path, "rb") as handle:
            return handle.read()

    read = getattr(reader, "read", None)
    if callable(read):
        data = read(path)
    elif callable(reader):
        data = reader(path)
    else:
        raise TypeError("an include reader must be callable or provide a read(path) method")

    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


class Include(DirectivePlugin):
    """Include the content of a local file inside a document.

    With no configuration the directive keeps its original installation
    behaviour: an include may only reference files inside the directory of
    the source file that owns the directive, so parent traversal and
    absolute paths are rejected.

    Pass ``allowed_dirs`` to give a document an explicit authorization
    policy: only files whose resolved path lies inside one of the listed
    directories can be included. The policy is evaluated for every expansion
    and child parse states share the same ``env``, so nested includes respect
    the same allowlist. Pass ``reader`` to replace direct disk reads with a
    countable local reader; it receives the resolved file path and returns
    the file bytes.
    """

    def __init__(
        self,
        allowed_dirs: Optional[Sequence[PathLike]] = None,
        reader: Optional[Any] = None,
    ) -> None:
        self.allowed_dirs: Optional[List[str]] = _normalize_allowed_dirs(allowed_dirs)
        self.reader: Optional[Any] = reader

    def _allowed_dirs(self, state: "BlockState") -> Optional[List[str]]:
        env_dirs = state.env.get(INCLUDE_ALLOWED_DIRS_ENV)
        if env_dirs is not None:
            return _normalize_allowed_dirs(env_dirs)
        return self.allowed_dirs

    def _reader(self, state: "BlockState") -> Optional[Any]:
        env_reader = state.env.get(INCLUDE_READER_ENV)
        if env_reader is not None:
            return env_reader
        return self.reader

    def parse(
        self, block: "BlockParser", m: Match[str], state: "BlockState"
    ) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
        source_file = state.env.get("__file__")
        if not source_file:
            return {"type": "block_error", "raw": "Missing source file"}

        encoding = "utf-8"
        options = self.parse_options(m)
        if options:
            attrs = dict(options)
            if "encoding" in attrs:
                encoding = attrs["encoding"]
        else:
            attrs = {}

        relpath = self.parse_title(m)
        source_file = os.path.realpath(source_file)
        source_dir = os.path.dirname(source_file)
        dest = os.path.realpath(os.path.join(source_dir, relpath))

        allowed_dirs = self._allowed_dirs(state)
        if allowed_dirs is None:
            # No policy installed: preserve the original source-directory boundary.
            if os.path.isabs(relpath) or os.path.commonpath([source_dir, dest]) != source_dir:
                return {
                    "type": "block_error",
                    "raw": "Could not include outside source dir: " + relpath,
                }
        elif not any(_is_within_directory(dest, directory) for directory in allowed_dirs):
            # Authorize before touching the reader so denied files are never read.
            return {
                "type": "block_error",
                "raw": "Could not include outside allowed directories: " + relpath,
            }

        if dest == source_file:
            return {
                "type": "block_error",
                "raw": "Could not include self: " + relpath,
            }

        include_stack = state.env.setdefault(_INCLUDE_STACK_ENV, [])
        source_added = False
        if source_file not in include_stack:
            include_stack.append(source_file)
            source_added = True
        if dest in include_stack:
            if source_added:
                include_stack.pop()
            return {
                "type": "block_error",
                "raw": "Could not include circular reference: " + relpath,
            }

        reader = self._reader(state)
        include_stack.append(dest)
        try:
            try:
                content_bytes = _read_bytes(reader, dest)
            except OSError:
                return {
                    "type": "block_error",
                    "raw": "Could not find file: " + relpath,
                }

            content = content_bytes.decode(encoding)

            ext = os.path.splitext(dest)[1]
            if ext in {".md", ".markdown", ".mkd"}:
                content = content.replace("\r\n", "\n").replace("\r", "\n")
                new_state = state.child_state(content)
                previous_file = new_state.env.get("__file__")
                new_state.env["__file__"] = dest
                try:
                    block.parse(new_state)
                finally:
                    if previous_file is None:
                        new_state.env.pop("__file__", None)
                    else:
                        new_state.env["__file__"] = previous_file
                return new_state.tokens

            elif ext in {".html", ".xhtml", ".htm"}:
                return {"type": "block_html", "raw": content}

            attrs["filepath"] = dest
            return {
                "type": "include",
                "raw": content,
                "attrs": attrs,
            }
        finally:
            include_stack.pop()
            if source_added:
                include_stack.pop()

    def __call__(self, directive: BaseDirective, md: "Markdown") -> None:
        directive.register("include", self.parse)
        if md.renderer and md.renderer.NAME == "html":
            md.renderer.register("include", render_html_include)


def render_html_include(renderer: "HTMLRenderer", text: str, **attrs: Any) -> str:
    return '<pre class="directive-include">\n' + renderer.escape_raw(text) + "</pre>\n"
