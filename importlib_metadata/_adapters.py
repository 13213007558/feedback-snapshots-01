from __future__ import annotations

import email.message
import email.policy
import re
import textwrap
from collections.abc import Iterable

from ._text import FoldedCase


class RawPolicy(email.policy.EmailPolicy):
    def fold(self, name, value):
        folded = self.linesep.join(
            textwrap
            .indent(value, prefix=' ' * 8, predicate=lambda line: True)
            .lstrip()
            .splitlines()
        )
        return f'{name}: {folded}{self.linesep}'


class Message(email.message.Message):
    r"""
    Specialized Message subclass to handle metadata naturally.

    Reads values that may have newlines in them and converts the
    payload to the Description.

    >>> msg_text = textwrap.dedent('''
    ...     Name: Foo
    ...     Version: 3.0
    ...     License: blah
    ...             de-blah
    ...     <BLANKLINE>
    ...     First line of description.
    ...     Second line of description.
    ...     <BLANKLINE>
    ...     Fourth line!
    ...     ''').lstrip().replace('<BLANKLINE>', '')
    >>> msg = Message(email.message_from_string(msg_text))
    >>> msg['Description']
    'First line of description.\nSecond line of description.\n\nFourth line!\n'

    Message should render even if values contain newlines.

    >>> print(msg)
    Name: Foo
    Version: 3.0
    License: blah
            de-blah
    Description: First line of description.
            Second line of description.
    <BLANKLINE>
            Fourth line!
    <BLANKLINE>
    <BLANKLINE>
    """

    multiple_use_keys = frozenset(
        map(
            FoldedCase,
            [
                'Classifier',
                'Import-Name',
                'Import-Namespace',
                'License-File',
                'Obsoletes-Dist',
                'Platform',
                'Project-URL',
                'Provides-Dist',
                'Provides-Extra',
                'Requires-Dist',
                'Requires-External',
                'Supported-Platform',
                'Dynamic',
            ],
        )
    )
    """
    Keys that may be indicated multiple times in Core Metadata.
    """

    def __new__(cls, orig: email.message.Message):
        res = super().__new__(cls)
        vars(res).update(vars(orig))
        return res

    def __init__(self, *args, **kwargs):
        self._headers = self._repair_headers()

    # suppress spurious error from mypy
    def __iter__(self):
        return super().__iter__()

    def __getitem__(self, item):
        """
        Override parent behavior to typical dict behavior.

        ``email.message.Message`` will emit None values for missing
        keys. Typical mappings, including this ``Message``, will raise
        a key error for missing keys.

        Ref python/importlib_metadata#371.
        """
        res = super().__getitem__(item)
        if res is None:
            raise KeyError(item)
        return res

    def _repair_headers(self):
        def redent(value):
            "Correct for RFC822 indentation"
            indent = ' ' * 8
            if not value or '\n' + indent not in value:
                return value
            return textwrap.dedent(indent + value)

        headers = [(key, redent(value)) for key, value in vars(self)['_headers']]
        if self._payload:
            headers.append(('Description', self.get_payload()))
            self.set_payload('')
        return headers

    def as_string(self):
        return super().as_string(policy=RawPolicy())

    def shared(self, fields: Iterable[str]) -> SharedMessage:
        """
        Return a shareable view of this metadata limited to ``fields``.

        Only the named fields are retained, in their original order and
        with all of their values; fields not named (including anything
        meant for maintainers only) are unreachable through the returned
        view. Calling ``shared`` again on a view narrows it further.
        """
        return SharedMessage(self, fields)

    @property
    def json(self):
        """
        Convert PackageMetadata to a JSON-compatible format
        per PEP 0566.
        """

        def transform(key):
            value = self.get_all(key) if key in self.multiple_use_keys else self[key]
            if key == 'Keywords':
                value = re.split(r'\s+', value)
            tk = key.lower().replace('-', '_')
            return tk, value

        return dict(map(transform, map(FoldedCase, self)))


class SharedMessage(Message):
    r"""
    A shareable view of a :class:`Message` limited to approved fields.

    The view presents only the headers named in ``fields``; every other
    header, including anything meant for maintainers only, is absent from
    every accessor, so it cannot leak through one entry point when another
    was approved. Repeated headers keep every value and their original
    order, and a value folded across continuation lines stays one item.

    >>> full = Message(email.message_from_string(textwrap.dedent('''
    ...     Name: ticket-pkg
    ...     Version: 2.3.1
    ...     Requires-Dist: wheel >= 1.0
    ...     Requires-Dist: private @ https://intranet.example/x-1.whl
    ...     Author-Email: Maint <maint@internal.example>
    ...     License: line one
    ...             line two
    ...     ''').lstrip()))
    >>> shared = full.shared(('Name', 'Version', 'Requires-Dist'))
    >>> list(shared)
    ['Name', 'Version', 'Requires-Dist', 'Requires-Dist']
    >>> shared.get_all('Requires-Dist')
    ['wheel >= 1.0', 'private @ https://intranet.example/x-1.whl']
    >>> shared['License']
    Traceback (most recent call last):
    ...
    KeyError: 'License'
    >>> shared.json['requires_dist']
    ['wheel >= 1.0', 'private @ https://intranet.example/x-1.whl']
    >>> 'author_email' in shared.json
    False
    """

    def __new__(cls, orig: Message, fields: Iterable[str]):
        res = super().__new__(cls, orig)
        allowed = frozenset(map(FoldedCase, fields))
        res._allowed = allowed
        return res

    def __init__(self, orig: Message, fields: Iterable[str]):
        # Repair the headers as a plain Message would, then retain only
        # the approved fields so every accessor sees the same restriction.
        super().__init__()
        self._headers = [
            (key, value)
            for key, value in self._headers
            if FoldedCase(key) in self._allowed
        ]
        del self._allowed
