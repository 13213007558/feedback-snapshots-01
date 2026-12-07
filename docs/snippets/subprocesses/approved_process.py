from pathlib import Path

from anyio import ManagedProcessLauncher, run


async def archive_document(
    launcher: ManagedProcessLauncher, document: Path, output_dir: Path
) -> None:
    # The approval freezes the directory and environment that the converter will
    # actually receive, so later changes to service settings or the request's
    # override mapping cannot change this delivery.
    approval = launcher.prepare(
        cwd=output_dir,
        env={"DOCUMENT_NAME": document.name, "OUTPUT_FORMAT": "pdf"},
    )
    result = await launcher.run_process(
        approval,
        ["/usr/local/bin/document-converter", "--input", str(document)],
    )
    if result.returncode != 0:
        raise RuntimeError(f"document conversion failed for {document.name}")


async def main() -> None:
    launcher = ManagedProcessLauncher(
        default_cwd=Path("/srv/archive/work"),
        inherited_names=("PATH", "LANG"),
    )
    await archive_document(
        launcher,
        Path("/srv/archive/incoming/report.docx"),
        Path("/srv/archive/work"),
    )


run(main)
