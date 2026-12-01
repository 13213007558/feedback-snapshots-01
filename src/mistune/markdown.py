from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple, Union

from .block_parser import BlockParser
from .core import BaseRenderer, BlockState, InlineState
from .inline_parser import InlineParser
from .plugins import Plugin
from .source_map import INLINE_BASE_KEY, POSITION_KEY, SOURCE_MAP_KEY, SourceMap


class Markdown:
    """Markdown instance to convert markdown text into HTML or other formats.
    Here is an example with the HTMLRenderer::

        from mistune import HTMLRenderer

        md = Markdown(renderer=HTMLRenderer(escape=False))
        md('hello **world**')

    :param renderer: a renderer to convert parsed tokens
    :param block: block level syntax parser
    :param inline: inline level syntax parser
    :param plugins: mistune plugins to use
    :param source_map: when True, record the original source range of every
        token. Reach it through ``state.source_map``; rendering and the token
        payload are otherwise unchanged.
    """

    def __init__(
        self,
        renderer: Optional[BaseRenderer] = None,
        block: Optional[BlockParser] = None,
        inline: Optional[InlineParser] = None,
        plugins: Optional[Iterable[Plugin]] = None,
        source_map: bool = False,
    ):
        if block is None:
            block = BlockParser() if inline is None else BlockParser(max_nested_level=inline.max_nested_level)

        if inline is None:
            inline = InlineParser(max_nested_level=block.max_nested_level)

        self.renderer = renderer
        self.block: BlockParser = block
        self.inline: InlineParser = inline
        self.source_map_enabled = source_map
        self.before_parse_hooks: List[Callable[["Markdown", BlockState], None]] = []
        self.before_render_hooks: List[Callable[["Markdown", BlockState], Any]] = []
        self.after_render_hooks: List[
            Callable[["Markdown", Union[str, List[Dict[str, Any]]], BlockState], Union[str, List[Dict[str, Any]]]]
        ] = []

        if plugins:
            for plugin in plugins:
                plugin(self)

    def use(self, plugin: Plugin) -> None:
        plugin(self)

    def render_state(self, state: BlockState) -> Union[str, List[Dict[str, Any]]]:
        data = self._iter_render(state.tokens, state)
        if self.renderer:
            return self.renderer(data, state)
        return list(data)

    def _iter_render(self, tokens: Iterable[Dict[str, Any]], state: BlockState) -> Iterable[Dict[str, Any]]:
        for tok in tokens:
            if "children" in tok:
                children = self._iter_render(tok["children"], state)
                tok["children"] = list(children)
            elif "text" in tok:
                text = tok.pop("text")
                inline_text = text.strip(" \r\n\t\f")
                inline_state = InlineState(state.env)
                if state.source_map is not None:
                    if INLINE_BASE_KEY in tok:
                        base = tok[INLINE_BASE_KEY]
                        # table cells share their row's line start; locate the
                        # actual content column by searching to the line end.
                        line_end = state.source_map.normalized.find("\n", base)
                        if line_end < 0:
                            line_end = len(state.source_map.normalized)
                        located = state.source_map.normalized[base:line_end].find(inline_text)
                        if located > 0:
                            base += located
                    elif POSITION_KEY in tok:
                        # structural tokens (table cells, ...) carry no inline
                        # base of their own; anchor their text at the inherited
                        # container range.
                        base = tok[POSITION_KEY][0]
                    else:
                        base = None
                    if base is not None:
                        inline_state.base = base
                # process inline text
                # avoid striping emsp or other unicode spaces
                tok["children"] = self.inline(inline_text, state.env, inline_state)
            yield tok

    def parse(self, s: str, state: Optional[BlockState] = None) -> Tuple[Union[str, List[Dict[str, Any]]], BlockState]:
        """Parse and convert the given markdown string. If renderer is None,
        the returned **result** will be parsed markdown tokens.

        :param s: markdown string
        :param state: instance of BlockState
        :returns: result, state
        """
        if state is None:
            state = self.block.state_cls()

        raw_text = s
        # normalize line separator
        s = s.replace("\r\n", "\n")
        s = s.replace("\r", "\n")
        if not s.endswith("\n"):
            s += "\n"

        if self.source_map_enabled:
            source_map = SourceMap(raw_text, s)
            state.source_map = source_map
            state.env[SOURCE_MAP_KEY] = source_map

        state.process(s)

        for hook in self.before_parse_hooks:
            hook(self, state)

        self.block.parse(state)

        if state.source_map is not None:
            state.source_map.fill_inherited(state.tokens)

        for hook2 in self.before_render_hooks:
            hook2(self, state)

        result = self.render_state(state)

        for hook3 in self.after_render_hooks:
            result = hook3(self, result, state)
        return result, state

    def read(
        self, filepath: str, encoding: str = "utf-8", state: Optional[BlockState] = None
    ) -> Tuple[Union[str, List[Dict[str, Any]]], BlockState]:
        if state is None:
            state = self.block.state_cls()

        state.env["__file__"] = filepath
        with open(filepath, "rb") as f:
            s = f.read()

        s2 = s.decode(encoding)
        return self.parse(s2, state)

    def __call__(self, s: str) -> Union[str, List[Dict[str, Any]]]:
        if s is None:
            s = "\n"
        return self.parse(s)[0]
