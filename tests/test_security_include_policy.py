import os
import tempfile
from unittest import TestCase

from mistune import create_markdown
from mistune.directives import Include, RSTDirective
from mistune.directives.include import INCLUDE_ALLOWED_DIRS_ENV, INCLUDE_READER_ENV


def realpath(path: str) -> str:
    return os.path.realpath(path)


class CountingLocalReader:
    """A countable local reader replacing the directive's own disk read.

    Every admitted include is served through ``read(path)``; the resolved path
    is recorded in ``calls`` so the acceptance checks can audit exactly which
    files were read. The bytes still come from the ordinary temporary fragment
    files, keeping the fixtures realistic.
    """

    def __init__(self) -> None:
        self.calls = []

    def read(self, path: str) -> bytes:
        resolved = realpath(path)
        self.calls.append(resolved)
        with open(resolved, "rb") as handle:
            return handle.read()

    def read_paths(self):
        return list(self.calls)

    def read_count(self, path: str) -> int:
        return self.calls.count(realpath(path))


class ScriptedReader:
    """An in-memory countable reader with no disk access at all."""

    def __init__(self, contents):
        self._contents = {realpath(path): data for path, data in contents.items()}
        self.calls = []

    def read(self, path: str) -> bytes:
        resolved = realpath(path)
        self.calls.append(resolved)
        return self._contents[resolved]


class IncludeDirectoryPolicyTestBase(TestCase):
    def setUp(self):
        self.temp_root = tempfile.TemporaryDirectory(prefix="include-policy-")
        self.root = self.temp_root.name

        # The two controlled directories each hold a same-named fragment.
        self.allowed_dir = tempfile.mkdtemp(prefix="allowed-fragments-", dir=self.root)
        self.denied_dir = tempfile.mkdtemp(prefix="denied-fragments-", dir=self.root)
        self.docs_dir = os.path.join(self.root, "docs")
        os.mkdir(self.docs_dir)

        self.allowed_name = os.path.basename(self.allowed_dir)
        self.denied_name = os.path.basename(self.denied_dir)
        # Relative references from the docs directory to each fragment dir.
        self.rel_allowed_shared = "../" + self.allowed_name + "/shared.md"
        self.rel_denied_shared = "../" + self.denied_name + "/shared.md"
        self.rel_allowed_outer = "../" + self.allowed_name + "/outer.md"
        # Relative reference from inside the allowed directory to the denied one.
        self.rel_denied_from_allowed = "../" + self.denied_name + "/shared.md"

        self.allowed_shared = os.path.join(self.allowed_dir, "shared.md")
        self.allowed_nested = os.path.join(self.allowed_dir, "nested.md")
        self.allowed_outer = os.path.join(self.allowed_dir, "outer.md")
        self.allowed_inner = os.path.join(self.allowed_dir, "inner.md")
        self.denied_shared = os.path.join(self.denied_dir, "shared.md")

        self.guide_allowed = os.path.join(self.docs_dir, "guide-allowed.md")
        self.guide_denied = os.path.join(self.docs_dir, "guide-denied.md")
        self.guide_nested = os.path.join(self.docs_dir, "guide-nested.md")

        with open(self.allowed_shared, "w", encoding="utf-8") as f:
            f.write(
                "# Allowed Shared Fragment\n\n"
                "This is the normal **approved** documentation fragment.\n\n"
                ".. include:: nested.md\n"
            )
        with open(self.allowed_nested, "w", encoding="utf-8") as f:
            f.write("### Allowed Nested Fragment\n\nNested text follows the same license.\n")
        with open(self.allowed_inner, "w", encoding="utf-8") as f:
            f.write("## Allowed Inner Fragment\n\nInner sibling content reached by a nested include.\n")
        with open(self.allowed_outer, "w", encoding="utf-8") as f:
            f.write(
                "# Allowed Outer Fragment\n\n"
                "Outer introduction of the nested document.\n\n"
                ".. include:: inner.md\n\n"
                ".. include:: " + self.rel_denied_from_allowed + "\n"
            )
        with open(self.denied_shared, "w", encoding="utf-8") as f:
            f.write("# Denied Shared Fragment\n\n" "This **DENIED-SECRET** fragment must never render or be read.\n")

        with open(self.guide_allowed, "w", encoding="utf-8") as f:
            f.write(
                "# Service Guide\n\n"
                "Opening paragraph of the service document.\n\n"
                ".. include:: " + self.rel_allowed_shared + "\n\n"
                "Closing paragraph after the controlled fragment.\n"
            )
        with open(self.guide_denied, "w", encoding="utf-8") as f:
            f.write(
                "# Service Guide\n\n"
                "Opening paragraph of the service document.\n\n"
                ".. include:: " + self.rel_denied_shared + "\n"
            )
        with open(self.guide_nested, "w", encoding="utf-8") as f:
            f.write("# Nested License Guide\n\n.. include:: " + self.rel_allowed_outer + "\n")

    def tearDown(self):
        self.temp_root.cleanup()

    def render_guide(self, guide, allowed_dirs=None, reader=None, env=None):
        include = Include(allowed_dirs=allowed_dirs, reader=reader)
        md = create_markdown(escape=False, plugins=[RSTDirective([include])])
        return md.read(guide, env=env)[0]


class TestIncludeDirectoryPolicy(IncludeDirectoryPolicyTestBase):
    def test_approved_document_renders_and_reader_logs_only_allowed_files(self):
        reader = CountingLocalReader()

        # Acceptance step 1: inspect the rendered result first.
        html = self.render_guide(self.guide_allowed, allowed_dirs=[self.allowed_dir], reader=reader)

        self.assertIn("<h1>Service Guide</h1>", html)
        self.assertIn("Opening paragraph of the service document.", html)
        self.assertIn("<h1>Allowed Shared Fragment</h1>", html)
        self.assertIn("normal <strong>approved</strong> documentation fragment", html)
        self.assertIn("<h3>Allowed Nested Fragment</h3>", html)
        self.assertIn("Nested text follows the same license.", html)
        self.assertIn("Closing paragraph after the controlled fragment.", html)
        self.assertNotIn("Denied Shared Fragment", html)
        self.assertNotIn("DENIED-SECRET", html)
        self.assertNotIn('class="error"', html)

        # Acceptance step 2: reconcile the actual reads the countable reader saw.
        calls = reader.read_paths()
        self.assertEqual(reader.read_count(self.allowed_shared), 1)
        self.assertEqual(reader.read_count(self.allowed_nested), 1)
        self.assertNotIn(realpath(self.denied_shared), calls)
        self.assertEqual(
            set(calls),
            {realpath(self.allowed_shared), realpath(self.allowed_nested)},
        )

    def test_unapproved_directory_renders_error_and_reader_reads_nothing(self):
        reader = CountingLocalReader()

        # Acceptance step 1: the denied fragment must not reach the render.
        html = self.render_guide(self.guide_denied, allowed_dirs=[self.allowed_dir], reader=reader)

        self.assertIn("Could not include outside allowed directories: " + self.rel_denied_shared, html)
        self.assertIn('<div class="error"><pre>', html)
        self.assertIn("<h1>Service Guide</h1>", html)
        self.assertNotIn("Denied Shared Fragment", html)
        self.assertNotIn("DENIED-SECRET", html)

        # Acceptance step 2: authorization is checked before reading, so the
        # unapproved file is never handed to the countable reader.
        self.assertEqual(reader.calls, [])

    def test_explicit_policy_can_approve_either_temp_directory(self):
        # The same denied-directory target is approved once the configuration
        # names that directory as an allowed root.
        reader = CountingLocalReader()
        html = self.render_guide(self.guide_denied, allowed_dirs=[self.denied_dir], reader=reader)

        self.assertIn("<h1>Denied Shared Fragment</h1>", html)
        self.assertIn("<strong>DENIED-SECRET</strong>", html)
        self.assertNotIn("Could not include outside allowed directories", html)
        self.assertEqual(reader.read_paths(), [realpath(self.denied_shared)])

    def test_nested_includes_inherit_the_same_allowlist(self):
        reader = CountingLocalReader()
        html = self.render_guide(self.guide_nested, allowed_dirs=[self.allowed_dir], reader=reader)

        # Rendered result: allowed outer + its allowed nested sibling render.
        self.assertIn("<h1>Allowed Outer Fragment</h1>", html)
        self.assertIn("Outer introduction of the nested document.", html)
        self.assertIn("<h2>Allowed Inner Fragment</h2>", html)
        self.assertIn("Inner sibling content reached by a nested include.", html)
        # The nested attempt to escape into the unapproved directory is blocked.
        self.assertIn(
            "Could not include outside allowed directories: " + self.rel_denied_from_allowed,
            html,
        )
        self.assertNotIn("Denied Shared Fragment", html)
        self.assertNotIn("DENIED-SECRET", html)

        # Read ledger: every expansion used the same license; the denied file
        # was not read at any nesting depth.
        calls = reader.read_paths()
        self.assertEqual(reader.read_count(self.allowed_outer), 1)
        self.assertEqual(reader.read_count(self.allowed_inner), 1)
        self.assertNotIn(realpath(self.denied_shared), calls)

    def test_no_policy_installation_keeps_original_source_dir_behavior(self):
        md = create_markdown(escape=False, plugins=[RSTDirective([Include()])])

        # The legacy boundary still confines includes to the source document's
        # directory, so the sibling controlled directory stays outside.
        html = md.read(self.guide_allowed)[0]
        self.assertIn("Could not include outside source dir: " + self.rel_allowed_shared, html)
        self.assertNotIn("Allowed Shared Fragment", html)

        # Ordinary sibling includes inside the source directory still work.
        inside_note = os.path.join(self.docs_dir, "note.md")
        with open(inside_note, "w", encoding="utf-8") as f:
            f.write("# In-Doc Note\n\nLegacy sibling include still renders.\n")
        inside_guide = os.path.join(self.docs_dir, "guide-inside.md")
        with open(inside_guide, "w", encoding="utf-8") as f:
            f.write(".. include:: note.md\n")

        html = md.read(inside_guide)[0]
        self.assertIn("<h1>In-Doc Note</h1>", html)
        self.assertIn("Legacy sibling include still renders.", html)

    def test_per_document_env_policy_and_reader_propagate_to_nested_includes(self):
        reader = CountingLocalReader()
        md = create_markdown(escape=False, plugins=[RSTDirective([Include()])])

        html = md.read(
            self.guide_allowed,
            env={
                INCLUDE_ALLOWED_DIRS_ENV: [self.allowed_dir],
                INCLUDE_READER_ENV: reader,
            },
        )[0]

        self.assertIn("Allowed Shared Fragment", html)
        self.assertIn("Allowed Nested Fragment", html)
        self.assertEqual(
            set(reader.read_paths()),
            {realpath(self.allowed_shared), realpath(self.allowed_nested)},
        )

    def test_countable_memory_reader_serves_approved_fragment_without_disk(self):
        approved_fragment = os.path.join(self.allowed_dir, "memory-fragment.md")
        entry = os.path.join(self.allowed_dir, "memory-entry.md")
        reader = ScriptedReader(
            {
                approved_fragment: b"# Memory Fragment\n\nServed by the countable local reader.\n",
            }
        )
        md = create_markdown(escape=False, plugins=[RSTDirective([Include()])])
        state = md.block.state_cls()
        state.env[INCLUDE_ALLOWED_DIRS_ENV] = [self.allowed_dir]
        state.env[INCLUDE_READER_ENV] = reader
        state.env["__file__"] = entry

        html, _ = md.parse(".. include:: memory-fragment.md\n", state)

        self.assertIn("<h1>Memory Fragment</h1>", html)
        self.assertIn("Served by the countable local reader.", html)
        self.assertEqual(reader.calls, [realpath(approved_fragment)])

        # The same reader/policy rejects a target in the other temp directory
        # without issuing a read.
        denied_state = md.block.state_cls()
        denied_reader = ScriptedReader({self.denied_shared: b"# Denied\n"})
        denied_state.env[INCLUDE_ALLOWED_DIRS_ENV] = [self.allowed_dir]
        denied_state.env[INCLUDE_READER_ENV] = denied_reader
        denied_state.env["__file__"] = os.path.join(self.docs_dir, "memory-denied-entry.md")

        denied_html, _ = md.parse(".. include:: " + self.rel_denied_shared + "\n", denied_state)
        self.assertIn("Could not include outside allowed directories", denied_html)
        self.assertEqual(denied_reader.calls, [])
