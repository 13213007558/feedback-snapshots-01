"""Minimal command-line interface for rarfile module.
"""

import argparse
import sys

from .archive import RarFile
from .evidence import build_evidence, dumps_evidence

__all__ = ("main",)


def main(args: list[str]) -> None:
    p = argparse.ArgumentParser(description=__doc__,
                                prog="python3 -m rarfile")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("-l", "--list", metavar="<rarfile>",
                   help="Show archive listing")
    g.add_argument("-e", "--extract", nargs=2,
                   metavar=("<rarfile>", "<output_dir>"),
                   help="Extract archive into target dir")
    g.add_argument("-t", "--test", metavar="<rarfile>",
                   help="Test if a archive is valid")
    g.add_argument("-E", "--evidence", metavar="<rarfile>",
                   help="Write offline-checkable member evidence as JSON")
    p.add_argument("-p", "--password", metavar="<password>",
                   help="Password for encrypted archives")
    p.add_argument("--no-verify", action="store_true",
                   help="Do not re-read member data when building evidence")
    p.add_argument("--part-only", action="store_true",
                   help="Treat evidence input as a single volume")
    cmd = p.parse_args(args)

    if cmd.list:
        with RarFile(cmd.list) as rf:
            if cmd.password:
                rf.setpassword(cmd.password)
            rf.printdir()
    elif cmd.test:
        with RarFile(cmd.test) as rf:
            rf.testrar(cmd.password)
    elif cmd.extract:
        with RarFile(cmd.extract[0]) as rf:
            if cmd.password:
                rf.setpassword(cmd.password)
            rf.extractall(cmd.extract[1])
    elif cmd.evidence:
        ev = build_evidence(cmd.evidence, password=cmd.password,
                            verify=not cmd.no_verify, part_only=cmd.part_only)
        sys.stdout.write(dumps_evidence(ev) + "\n")
