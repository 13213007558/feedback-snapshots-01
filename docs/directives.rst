.. _directives:

Directives
==========

A directive is an explicit markup block. It is extensible. Mistune v3
supports two directive styles:

1. reStructuredText style
2. fenced style

.. versionchanged:: 3.0

    Fenced-style directives were added in 3.0. Mistune v3 supports
    multiple directive styles. Thus, do not add each directive directly
    to the ``plugins`` parameter of ``mistune.create_markdown``. Wrap
    each directive in a directive style object instead::

        import mistune
        from mistune.directives import FencedDirective, RSTDirective
        from mistune.directives import Admonition, TableOfContents

        markdown = mistune.create_markdown(plugins=[
            'math',
            'footnotes',
            # ...
            FencedDirective([
                Admonition(),
                TableOfContents(),
            ]),
        ])

        markdown = mistune.create_markdown(plugins=[
            'math',
            'footnotes',
            # ...
            RSTDirective([
                Admonition(),
                TableOfContents(),
            ]),
        ])

A **reStructuredText** directive uses syntax from reStructuredText_:

.. code-block:: text

    .. directive-type:: title
       :option-key: option value
       :option-key: option value

       content text here


A **fenced** directive looks like a fenced code block. It uses syntax
from `markdown-it-docutils`_:

.. code-block:: text

    ```{directive-type} title
    :option-key: option value
    :option-key: option value

    content text here
    ```

.. _reStructuredText: https://docutils.sourceforge.io/docs/ref/rst/restructuredtext.html#directives

.. _`markdown-it-docutils`: https://executablebooks.github.io/markdown-it-docutils/


Choose the directive style that is best for your project.

Admonitions
-----------

The reStructuredText style syntax:

.. code-block:: text

    .. warning::

       You are looking at the **dev** documentation. Check out our
       [stable](/stable/) documentation instead.

The fenced style syntax:

.. code-block:: text

    ```{warning}
    You are looking at the **dev** documentation. Check out our
    [stable](/stable/) documentation instead.
    ```

Admonitions support these ``directive-name`` values:

.. code-block:: text

    attention  caution  danger  error
    hint  important  note  tip  warning

To enable admonitions::

    import mistune
    from mistune.directives import Admonition

    markdown = mistune.create_markdown(
        plugins=[
            ...
            RSTDirective([Admonition()]),
            # FencedDirective([Admonition()]),
        ]
    )


Table of Contents
-----------------

.. code-block:: text

    .. toc:: Table of Contents
       :max-level: 3

The TOC plugin is a directive. It adds a table of contents to the
document. This example puts the TOC before the headings:

.. code-block:: text

   Here is the first paragraph, and we put TOC below.

   .. toc::

   # H1 title

   ## H2 title

   # H1 title

The rendered HTML contains the TOC at the ``.. toc::`` position. To enable
the TOC plugin::

    import mistune
    from mistune.directives import RSTDirective, TableOfContents

    markdown = mistune.create_markdown(
        plugins=[
            # ...
            RSTDirective([TableOfContents()]),
        ]
    )

Include
-------

.. code-block:: text

    .. include:: hello.md

The ``include`` plugin embeds content from other files. Use it for
documentation generators.

With no arguments the directive keeps its original safety boundary: an
include may only reference files inside the directory of the source file
that contains the directive, and parent traversal or absolute paths are
rejected.

For a document service that maintains controlled fragment directories,
pass ``allowed_dirs`` to declare the directories this document pipeline is
allowed to read from. A target is accepted only when its resolved path is
inside one of the listed directories. The policy is evaluated for every
expansion, so nested includes follow the same allowlist::

    import mistune
    from mistune.directives import Include, RSTDirective

    markdown = mistune.create_markdown(
        plugins=[
            RSTDirective([
                Include(allowed_dirs=["/srv/docs/fragments", "/srv/docs/sections"]),
            ]),
        ]
    )
    html = markdown.read("/srv/docs/guide.md")[0]

The allowlist and reader can also be supplied per render through
``Markdown.read(..., env=...)`` using the
``mistune.directives.include.INCLUDE_ALLOWED_DIRS_ENV`` and
``INCLUDE_READER_ENV`` keys; the values are shared with every nested child
state.

The file read itself goes through an injectable reader. Pass a callable or
an object with a ``read(path)`` method (it must return ``bytes`` or
``str``) to replace disk access, for example with a counting reader used in
tests::

    class CountingReader:
        def __init__(self):
            self.read_paths = []

        def read(self, path):
            self.read_paths.append(path)
            with open(path, "rb") as f:
                return f.read()

    reader = CountingReader()
    include = Include(allowed_dirs=["/srv/docs/fragments"], reader=reader)

Authorization is checked before the reader is called, so a path outside the
allowlist is never read.


Image
-----

.. code-block:: text

    ```{image} https://domain/path.png
    :alt: alt text
    :width: 800
    :height: 500
    ```

Figure
------

.. code-block:: text

    ```{figure} https://domain/path.png
    :alt: alt text
    :width: 800
    :height: 500
    ```
