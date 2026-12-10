# Copyright 2005 Joe Wreschnig
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

"""Full tag list for any given file."""

import sys

from ._util import SignalHandler, OptionParser


_sig = SignalHandler()


def _print_ogg_carrier(filename):
    """List every logical stream of a multiplexed/damaged Ogg carrier.

    The generic ``File(filename)`` output only describes the first
    detected stream. A physical Ogg file can interleave several serials,
    and a truncated page of one stream must not hide the tags of the
    others. This additive section reports all streams together with
    damage attribution. It stays silent for ordinary single-stream Ogg
    files and never affects the primary output.
    """

    try:
        with open(filename, "rb") as handle:
            if handle.read(4) != b"OggS":
                return

        from mutagen.ogg import OggCarrier
        carrier = OggCarrier(filename)
        if len(carrier.streams) <= 1 and not carrier.damages:
            return

        for stream in carrier.streams.values():
            print(stream.pprint())
        for damage in carrier.damages:
            if damage.serial is None:
                print(u"! " + str(damage))
    except Exception as err:
        print(u"- Ogg stream scan unavailable: %s" % err)


def main(argv):
    from mutagen import File

    parser = OptionParser(usage="usage: %prog [options] FILE [FILE...]")
    parser.add_option("--no-flac", help="Compatibility; does nothing.")
    parser.add_option("--no-mp3", help="Compatibility; does nothing.")
    parser.add_option("--no-apev2", help="Compatibility; does nothing.")

    (options, args) = parser.parse_args(argv[1:])
    if not args:
        raise SystemExit(parser.print_help() or 1)

    for filename in args:
        print(u"--", filename)
        try:
            print(u"-", File(filename).pprint())
        except AttributeError:
            print(u"- Unknown file type")
        except Exception as err:
            print(str(err))
        _print_ogg_carrier(filename)
        print(u"")


def entry_point():
    _sig.init()
    return main(sys.argv)
