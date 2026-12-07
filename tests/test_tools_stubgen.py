from __future__ import annotations

import ast
import json
import textwrap
from typing import TYPE_CHECKING

import pytest

from dissect.cstruct.cstruct import cstruct
from dissect.cstruct.tools import stubgen

if TYPE_CHECKING:
    from pathlib import Path

RESTRICTED_CDEF = """
#define SECRET_TOKEN 0xdeadbeef

enum Color : uint16 {
    RED = 1,
    GREEN = 2,
    BLUE = 4,
};

struct Header {
    Color kind;
    uint32 length;
    uint32 RED;
    uint32 secret;
};

struct Packet {
    Color kind;
    uint8 payload;
};
"""

RESTRICTED_LEVELS = {
    "SECRET_TOKEN": stubgen.Level.INTERNAL,
    "Color": stubgen.Level.INTERNAL,
    "Header.secret": stubgen.Level.INTERNAL,
}


@pytest.mark.parametrize(
    ("cdef", "expected"),
    [
        pytest.param(
            """
            enum Test {
                A = 1,
                B = 2,
            };
            """,
            """
            class Test(Enum):
                A = ...
                B = ...

            """,
            id="enum",
        ),
        pytest.param(
            """
            enum Test : int8 {
                A = 1,
                B = 2,
            };
            """,
            """
            class Test(Enum):
                A = ...
                B = ...

            """,
            id="enum-int8",
        ),
        pytest.param(
            """
            flag Test {
                A = 1,
                B = 2,
            };
            """,
            """
            class Test(Flag):
                A = ...
                B = ...

            """,
            id="flag",
        ),
    ],
)
def test_generate_enum_stub(cs: cstruct, cdef: str, expected: str) -> None:
    cs.load(cdef)

    # We don't want to strip all trailing whitespace in case it's part of the intended expected output
    # So just remove one newline from the final """ block
    assert stubgen.generate_enum_stub(cs.Test) == textwrap.dedent(expected).lstrip()[:-1]


@pytest.mark.parametrize(
    ("cdef", "expected"),
    [
        pytest.param(
            """
            struct Test {
                uint8 a;
                uint8 b;
                unsigned short c;
            };
            """,
            """
            class Test(Structure):
                a: uint8
                b: uint8
                c: uint16
                @overload
                def __init__(self, /, a: uint8 | None = ..., b: uint8 | None = ..., c: uint16 | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="basic",
        ),
        pytest.param(
            """
            struct Test {
                uint8 a[4];
                char b[4];
                wchar c[4];
            };
            """,
            """
            class Test(Structure):
                a: Array[uint8]
                b: CharArray
                c: WcharArray
                @overload
                def __init__(self, /, a: Array[uint8] | None = ..., b: CharArray | None = ..., c: WcharArray | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,  # noqa: E501
            id="array",
        ),
        pytest.param(
            """
            struct Test {
                uint8 *a;
                uint8 *b[4];
            };
            """,
            """
            class Test(Structure):
                a: Pointer[uint8]
                b: Array[Pointer[uint8]]
                @overload
                def __init__(self, /, a: Pointer[uint8] | None = ..., b: Array[Pointer[uint8]] | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="pointer",
        ),
        pytest.param(
            """
            struct Test {
                union {
                    uint8 a;
                    uint8 b;
                };
            };
            """,
            """
            class Test(Structure):
                a: uint8
                b: uint8
                @overload
                def __init__(self, /, a: uint8 | None = ..., b: uint8 | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="anonymous-nested",
        ),
        pytest.param(
            """
            struct Test {
                union {
                    uint8 a;
                    uint8 b;
                } x;
            };
            """,
            """
            class Test(Structure):
                class __anonymous_0__(Union):
                    a: uint8
                    b: uint8
                    @overload
                    def __init__(self, /, a: uint8 | None = ..., b: uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

                x: __anonymous_0__
                @overload
                def __init__(self, /, x: __anonymous_0__ | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="named-nested",
        ),
        pytest.param(
            """
            struct Test {
                struct {
                    uint8 a;
                    uint8 b;
                } x[4];
            };
            """,
            """
            class Test(Structure):
                class __anonymous_0__(Structure):
                    a: uint8
                    b: uint8
                    @overload
                    def __init__(self, /, a: uint8 | None = ..., b: uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

                x: Array[__anonymous_0__]
                @overload
                def __init__(self, /, x: Array[__anonymous_0__] | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="named-nested-array",
        ),
        pytest.param(
            """
            struct Test {
                uint8 self;
                uint8 _self;
            };
            """,
            """
            class Test(Structure):
                self: uint8
                _self: uint8
                @overload
                def __init__(__self, /, self: uint8 | None = ..., _self: uint8 | None = ...): ...
                @overload
                def __init__(__self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="field-named-self",
        ),
    ],
)
def test_generate_structure_stub(cs: cstruct, cdef: str, expected: str) -> None:
    cs.load(cdef)

    # We don't want to strip all trailing whitespace in case it's part of the intended expected output
    # So just remove one newline from the final """ block
    stub = stubgen.generate_structure_stub(cs.Test)
    assert stub == textwrap.dedent(expected).lstrip()[:-1]
    compile(stub, "<stub>", "exec")


@pytest.mark.parametrize(
    ("cdef", "expected"),
    [
        pytest.param(
            """
            #define TEST 1

            enum TestEnum {
                A = 1,
                B = 2,
            };

            struct TestStruct {
                uint8 a;
            };
            """,
            """
            class cstruct(cstruct):
                TEST: Literal[1] = ...
                class TestEnum(Enum):
                    A = ...
                    B = ...

                class TestStruct(Structure):
                    a: cstruct.uint8
                    @overload
                    def __init__(self, /, a: cstruct.uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="cstruct-stub",
        ),
        pytest.param(
            """
            typedef struct Test{
                uint8 a;
            } _test;
            """,
            """
            class cstruct(cstruct):
                class Test(Structure):
                    a: cstruct.uint8
                    @overload
                    def __init__(self, /, a: cstruct.uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

                _test: TypeAlias = Test
            """,
            id="alias-stub",
        ),
        pytest.param(
            """
            typedef __u16 __fs16;
            typedef __u32 __fs32;
            typedef __u64 __fs64;

            struct Test {
                __fs16 a;
                __fs32 b;
                __fs64 c;
            };
            """,
            """
            class cstruct(cstruct):
                __fs16: TypeAlias = cstruct.uint16
                __fs32: TypeAlias = cstruct.uint32
                __fs64: TypeAlias = cstruct.uint64
                class Test(Structure):
                    a: cstruct.uint16
                    b: cstruct.uint32
                    c: cstruct.uint64
                    @overload
                    def __init__(self, /, a: cstruct.uint16 | None = ..., b: cstruct.uint32 | None = ..., c: cstruct.uint64 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,  # noqa: E501
            id="typedef-stub",
        ),
        pytest.param(
            """
            #define INT 1
            #define FLOAT 2.0
            #define STRING "hello"
            #define BYTES b'c'
            """,
            """
            class cstruct(cstruct):
                INT: Literal[1] = ...
                FLOAT: Literal[2.0] = ...
                STRING: Literal['hello'] = ...
                BYTES: Literal[b'c'] = ...
            """,
            id="define-literals",
        ),
        pytest.param(
            """
            typedef struct _Test {
                uint8 a;
            } Test, *pTest;
            """,
            """
            class cstruct(cstruct):
                class _Test(Structure):
                    a: cstruct.uint8
                    @overload
                    def __init__(self, /, a: cstruct.uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

                Test: TypeAlias = _Test
                pTest: TypeAlias = Pointer[cstruct._Test]
            """,
            id="pointer-alias",
        ),
        pytest.param(
            """
            struct A {
                uint8 a;
            };

            struct Test {
                A x;
            };
            """,
            """
            class cstruct(cstruct):
                class A(Structure):
                    a: cstruct.uint8
                    @overload
                    def __init__(self, /, a: cstruct.uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

                class Test(Structure):
                    x: cstruct.A
                    @overload
                    def __init__(self, /, x: cstruct.A | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="reference other struct",
        ),
        pytest.param(
            """
            struct A {
                uint8 a;
            };

            struct Test {
                A x[4];
            };
            """,
            """
            class cstruct(cstruct):
                class A(Structure):
                    a: cstruct.uint8
                    @overload
                    def __init__(self, /, a: cstruct.uint8 | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

                class Test(Structure):
                    x: Array[cstruct.A]
                    @overload
                    def __init__(self, /, x: Array[cstruct.A] | None = ...): ...
                    @overload
                    def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            """,
            id="reference other struct array",
        ),
    ],
)
def test_generate_cstruct_stub(cs: cstruct, cdef: str, expected: str) -> None:
    cs.load(cdef)

    # We don't want to strip all trailing whitespace in case it's part of the intended expected output
    # So just remove one newline from the final """ block
    assert stubgen.generate_cstruct_stub(cs) == textwrap.dedent(expected).lstrip()[:-1]


def test_generate_cstruct_stub_empty(cs: cstruct) -> None:
    expected = """
    class cstruct(cstruct):
        ...
    """

    assert stubgen.generate_cstruct_stub(cs) == textwrap.dedent(expected).strip()


def test_generate_file_stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    test_content = """
        from dissect.cstruct import cstruct

        structure_def = \"\"\"
        struct Test {
            uint32  a;
            uint32  b;
        };
        \"\"\"

        c_structure = cstruct().load(structure_def)
    """
    test_file = tmp_path.joinpath("stub.py")
    test_file.write_text(textwrap.dedent(test_content).strip())

    expected = """
        # Generated by cstruct-stubgen
        from typing import BinaryIO, Literal, TypeAlias, overload

        import dissect.cstruct as __cs__

        class _c_structure(__cs__.cstruct):
            class Test(__cs__.Structure):
                a: _c_structure.uint32
                b: _c_structure.uint32
                @overload
                def __init__(self, /, a: _c_structure.uint32 | None = ..., b: _c_structure.uint32 | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

        # Technically `c_structure` is an instance of `_c_structure`, but then we can't use it in type hints
        c_structure: TypeAlias = _c_structure
    """

    assert stubgen.generate_file_stub(test_file, tmp_path) == textwrap.dedent(expected).lstrip()

    assert stubgen.generate_file_stub(tmp_path.joinpath("unknown.py"), tmp_path) == ""

    with monkeypatch.context() as m:
        caplog.set_level("DEBUG")
        for path in [tmp_path, test_file]:
            m.setattr("sys.argv", ["cstruct-stubgen", str(path)])

            stub_file = test_file.with_suffix(".pyi")
            stub_file.unlink(missing_ok=True)
            caplog.clear()

            stubgen.main()
            assert stubgen.generate_file_stub(test_file, tmp_path) == stub_file.read_text()
            assert f"Writing stub of file {test_file.resolve()} to {stub_file.name}" in caplog.text

        m.setattr("sys.argv", ["cstruct-stubgen", str(tmp_path.joinpath("unknown.py"))])
        caplog.clear()

        stubgen.main()
        assert stubgen.generate_file_stub(test_file, tmp_path) == stub_file.read_text()
        assert caplog.text == ""


def test_generate_enum_stub_restricted(cs: cstruct) -> None:
    cs.load(
        """
        enum Color : uint16 {
            RED = 1,
            GREEN = 2,
        };
        """
    )

    internal = stubgen.generate_enum_stub(
        cs.Color, levels={"Color": stubgen.Level.INTERNAL}, target=stubgen.Level.INTERNAL
    )
    assert (
        internal
        == textwrap.dedent(
            """
        class Color(Enum):
            RED = ...
            GREEN = ...

        """
        ).lstrip()[:-1]
    )

    public = stubgen.generate_enum_stub(cs.Color, levels={"Color": stubgen.Level.INTERNAL}, target=stubgen.Level.PUBLIC)
    assert public == "class Color(Enum):\n    ...\n"
    compile(public, "<stub>", "exec")
    assert "RED" not in public and "GREEN" not in public


def test_generate_structure_stub_restricted(cs: cstruct) -> None:
    cs.load(
        """
        enum Color {
            RED = 1,
            GREEN = 2,
        };

        struct Header {
            Color kind;
            uint32 length;
            uint32 RED;
            uint32 secret;
        };
        """
    )
    levels = {"Color": stubgen.Level.INTERNAL, "Header.secret": stubgen.Level.INTERNAL}

    public = stubgen.generate_structure_stub(cs.Header, levels=levels, target=stubgen.Level.PUBLIC)
    expected = """
        class Header(Structure):
            kind: Color
            length: uint32
            RED: uint32
            @overload
            def __init__(self, /, kind: Color | None = ..., length: uint32 | None = ..., RED: uint32 | None = ...): ...
            @overload
            def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

    """
    assert public == textwrap.dedent(expected).lstrip()[:-1]
    compile(public, "<stub>", "exec")
    # The restricted field is gone, but the ordinary field that shares a name with an enum member stays
    assert "secret" not in public
    assert "RED: uint32" in public

    # A fully restricted structure is reduced to a bare placeholder
    cs.load(
        """
        struct Hidden {
            uint32 secret;
        };
        """
    )
    hidden = stubgen.generate_structure_stub(
        cs.Hidden, levels={"Hidden": stubgen.Level.INTERNAL}, target=stubgen.Level.PUBLIC
    )
    assert hidden == "class Hidden(Structure):\n    ...\n"
    compile(hidden, "<stub>", "exec")


def test_generate_cstruct_stub_restricted_aliases(cs: cstruct) -> None:
    cs.load(
        """
        typedef struct _Test {
            uint8 a;
        } Test, Hidden, *pTest;
        """
    )
    levels = {"Hidden": stubgen.Level.INTERNAL, "pTest": stubgen.Level.INTERNAL}

    public = stubgen.generate_cstruct_stub(cs, levels=levels, target=stubgen.Level.PUBLIC)
    compile(public, "<stub>", "exec")
    # Restricted aliases are withheld, but the underlying declaration and its public alias remain
    assert "class _Test(Structure):" in public
    assert "Test: TypeAlias = _Test" in public
    assert "Hidden" not in public and "pTest" not in public

    internal = stubgen.generate_cstruct_stub(cs, levels=levels, target=stubgen.Level.INTERNAL)
    assert "Hidden: TypeAlias = _Test" in internal
    assert "pTest: TypeAlias = Pointer[cstruct._Test]" in internal


def test_generate_cstruct_stub_levels(cs: cstruct) -> None:
    cs.load(RESTRICTED_CDEF)

    internal = stubgen.generate_cstruct_stub(cs, levels=RESTRICTED_LEVELS, target=stubgen.Level.INTERNAL)
    # The internal target is equivalent to the unrestricted output
    assert internal == stubgen.generate_cstruct_stub(cs)
    for internal_detail in ("RED = ...", "GREEN = ...", "BLUE = ...", "secret: cstruct.uint32", "SECRET_TOKEN"):
        assert internal_detail in internal

    public = stubgen.generate_cstruct_stub(cs, levels=RESTRICTED_LEVELS, target=stubgen.Level.PUBLIC)
    expected = """
        class cstruct(cstruct):
            class Color(Enum): ...

            class Header(Structure):
                kind: cstruct.Color
                length: cstruct.uint32
                RED: cstruct.uint32
                @overload
                def __init__(self, /, kind: cstruct.Color | None = ..., length: cstruct.uint32 | None = ..., RED: cstruct.uint32 | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

            class Packet(Structure):
                kind: cstruct.Color
                payload: cstruct.uint8
                @overload
                def __init__(self, /, kind: cstruct.Color | None = ..., payload: cstruct.uint8 | None = ...): ...
                @overload
                def __init__(self, fh: bytes | memoryview | bytearray | BinaryIO, /): ...

    """  # noqa: E501
    assert public == textwrap.dedent(expected).lstrip()[:-1]
    compile(public, "<stub>", "exec")

    # Both structures keep pointing at the same traceable placeholder declaration
    assert public.count("cstruct.Color") == 4
    for leaked in ("RED = ...", "GREEN", "BLUE", "secret", "SECRET_TOKEN"):
        assert leaked not in public
    # The ordinary field that happens to share an enum member name is not stripped
    assert "RED: cstruct.uint32" in public


def _wrapper_class_definitions(stub: str, wrapper_name: str) -> tuple[ast.ClassDef, set[str]]:
    tree = ast.parse(stub)
    wrapper = next(node for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == wrapper_name)
    defined = {node.name for node in wrapper.body if isinstance(node, (ast.ClassDef, ast.AnnAssign))}
    return wrapper, defined


def test_generate_file_stub_levels(tmp_path: Path) -> None:
    test_content = """
        from dissect.cstruct import cstruct

        cdef = '''
        #define SECRET_TOKEN 0xdeadbeef

        enum Color : uint16 {
            RED = 1,
            GREEN = 2,
            BLUE = 4,
        };

        struct Header {
            Color kind;
            uint32 length;
            uint32 RED;
            uint32 secret;
        };

        struct Packet {
            Color kind;
            uint8 payload;
        };
        '''

        protocol = cstruct().load(cdef)
    """
    test_file = tmp_path.joinpath("protocol.py")
    test_file.write_text(textwrap.dedent(test_content).strip())

    for target_name, target in (
        ("internal", stubgen.Level.INTERNAL),
        ("public", stubgen.Level.PUBLIC),
    ):
        stub = stubgen.generate_file_stub(test_file, tmp_path, levels=RESTRICTED_LEVELS, target=target)
        stub_file = tmp_path.joinpath(f"protocol_{target_name}.pyi")
        stub_file.write_text(stub)

        # Read the artifact back from disk and run the Python syntax check on that content
        read_back = stub_file.read_text()
        assert read_back == stub
        compile(read_back, str(stub_file), "exec")

    public = tmp_path.joinpath("protocol_public.pyi").read_text()
    internal = tmp_path.joinpath("protocol_internal.pyi").read_text()

    # Every reference into the wrapper class resolves to a definition in the same wrapper class
    wrapper, defined = _wrapper_class_definitions(public, "_protocol")
    builtin = set(cstruct().__dict__)
    referenced = {
        node.attr
        for node in ast.walk(wrapper)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "_protocol"
    }
    assert referenced <= defined | builtin

    for leaked in ("RED = ...", "GREEN", "BLUE", "secret", "SECRET_TOKEN"):
        assert leaked not in public
        assert leaked in internal

    # Only the two standard, non-revealing header comments are emitted
    comments = [line.strip() for line in public.splitlines() if line.lstrip().startswith("#")]
    assert comments == [
        "# Generated by cstruct-stubgen",
        "# Technically `protocol` is an instance of `_protocol`, but then we can't use it in type hints",
    ]


def test_main_levels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    test_file = tmp_path.joinpath("protocol.py")
    test_file.write_text(
        textwrap.dedent(
            """
            from dissect.cstruct import cstruct

            protocol = cstruct().load('''
                enum Color { RED = 1, GREEN = 2 };
                struct Header { Color kind; uint32 secret; };
            ''')
            """
        ).strip()
    )
    levels_file = tmp_path.joinpath("levels.json")
    levels_file.write_text(json.dumps({"Color": 1, "Header.secret": 1}))

    monkeypatch.setattr(
        "sys.argv",
        ["cstruct-stubgen", str(test_file), "--levels", str(levels_file), "--target", "public"],
    )
    stubgen.main()

    stub = test_file.with_suffix(".pyi").read_text()
    assert "class Color(__cs__.Enum): ..." in stub
    assert "kind: _protocol.Color" in stub
    assert "secret" not in stub and "RED" not in stub and "GREEN" not in stub
    compile(stub, str(test_file.with_suffix(".pyi")), "exec")
