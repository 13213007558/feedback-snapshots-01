import argparse
import json
import pathlib
import sys
from importlib.metadata import metadata

from readme_renderer.diagnostics import diagnose


def main(cli_args: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Renders a .md, .rst, or .txt README to HTML",
    )
    parser.add_argument("-p", "--package", help="Get README from package metadata",
                        action="store_true")
    parser.add_argument("-f", "--format", choices=["md", "rst", "txt"],
                        help="README format (inferred from input file name or package)")
    parser.add_argument('input', help="Input README file or package name")
    parser.add_argument('-o', '--output', help="Output file (default: stdout)",
                        default='-')
    parser.add_argument(
        "-d", "--diagnostics", action="store_true",
        help="Report location-aware diagnostics to stderr",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Emit diagnostics as JSON lines instead of the text report",
    )
    parser.add_argument(
        "--encoding", default=None,
        help="Encoding for the input file (default: BOM or UTF-8)",
    )
    args = parser.parse_args(cli_args)

    content_format = args.format
    source_name = args.input
    if args.package:
        message = metadata(args.input)
        source = message.get_payload()  # type: ignore[attr-defined] # noqa: E501,RUF100 https://peps.python.org/pep-0566/

        # Infer the format of the description from package metadata.
        if not content_format:
            content_type = message.get("Description-Content-Type", "text/x-rst")
            if content_type == "text/x-rst":
                content_format = "rst"
            elif content_type == "text/markdown":
                content_format = "md"
            elif content_type == "text/plain":
                content_format = "txt"
            else:
                raise ValueError(f"invalid content type {content_type} for package "
                                 "`long_description`")
    else:
        filename = pathlib.Path(args.input)
        content_format = content_format or filename.suffix.lstrip(".")
        source_name = str(filename)
        if args.encoding:
            with filename.open(encoding=args.encoding) as fp:
                source = fp.read()
        else:
            source = filename.read_bytes()

    normalized = {
        "md": "markdown", "markdown": "markdown",
        "gfm": "markdown", "commonmark": "markdown",
        "rst": "rst", "txt": "txt",
    }.get((content_format or "").lower())
    if normalized is None:
        raise ValueError(f"invalid README format: {content_format} (expected `md`, "
                         "`rst`, or `txt`)")

    show = args.diagnostics or args.json
    result = diagnose(
        source,
        normalized,
        encoding=args.encoding,
        source=source_name,
        # The structured report replaces the raw parser stream when requested;
        # otherwise keep docutils echoing its first blocking message.
        stream=None if show else sys.stderr,
    )
    rendered = result.rendered
    if show:
        for diagnostic in result.diagnostics:
            if diagnostic.stage == "decode" and diagnostic.severity == "info":
                continue
            if args.json:
                print(
                    json.dumps(diagnostic.to_dict(), ensure_ascii=False),
                    file=sys.stderr,
                )
            else:
                print(diagnostic.explain(), file=sys.stderr)
    elif rendered is None:
        # Keep the historical behavior of letting docutils echo RST parser
        # messages to stderr.  Failures outside the parser (decode, format
        # selection, missing Markdown extra, sanitizer) have no such stream,
        # so report their blocking records here.
        for diagnostic in result.diagnostics:
            if diagnostic.blocking and diagnostic.stage in {
                "decode", "select", "sanitize",
            }:
                print(diagnostic.explain(), file=sys.stderr)
    if rendered is None:
        sys.exit(1)
    if args.output == "-":
        print(rendered, file=sys.stdout)
    else:
        with open(args.output, "w") as fp:
            print(rendered, file=fp)


if __name__ == '__main__':
    main()
