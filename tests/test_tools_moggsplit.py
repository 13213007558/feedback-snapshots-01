
import os
import shutil
import tempfile

from tests.test_tools import _TTools
from tests import DATA_DIR, get_temp_copy


class TMOggSPlit(_TTools):

    TOOL_NAME = u"moggsplit"

    def setUp(self):
        super(TMOggSPlit, self).setUp()
        self.filename = get_temp_copy(
            os.path.join(DATA_DIR, 'multipagecomment.ogg'))

        # append the second file
        with open(self.filename, "ab") as first:
            to_append = os.path.join(
                DATA_DIR, 'multipage-setup.ogg')
            with open(to_append, "rb") as second:
                first.write(second.read())

    def tearDown(self):
        super(TMOggSPlit, self).tearDown()
        os.unlink(self.filename)

    def test_basic(self):
        d = os.path.dirname(self.filename)
        p = os.path.join(d, "%(stream)d.%(ext)s")
        res, out = self.call("--pattern", p, self.filename)
        self.failIf(res)
        self.failIf(out)

        for stream in [1002429366, 1806412655]:
            stream_path = os.path.join(
                d, str(stream) + ".ogg")
            self.failUnless(os.path.exists(stream_path))
            os.unlink(stream_path)


class TMOggSPlitDamagedMux(_TTools):

    TOOL_NAME = u"moggsplit"

    def test_damaged_last_page_keeps_other_stream(self):
        from tests.test_ogg import (
            build_dual_ogg_carrier, DUAL_SERIAL_A, DUAL_SERIAL_B)
        from mutagen.ogg import OggPage
        from mutagen.oggvorbis import OggVorbis

        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        filename = os.path.join(directory, "dual.ogg")
        with open(filename, "wb") as handle:
            # B's shortened final page is followed by A's EOS page,
            # the ordering that used to desync the sequential walker.
            handle.write(build_dual_ogg_carrier(
                order="roundrobin-b",
                damage=(DUAL_SERIAL_B, "tail-cut")))

        pattern = os.path.join(directory, "%(stream)d.ogg")
        ret, out, err = self.call2("--pattern", pattern, filename)

        self.assertEqual(ret, 0, msg=err)
        self.assertEqual(out, "")
        self.assertIn("damaged Ogg page", err)
        self.assertIn("0x22222222", err)
        self.assertIn("page 5", err)

        healthy_path = os.path.join(directory, "%d.ogg" % DUAL_SERIAL_A)
        damaged_path = os.path.join(directory, "%d.ogg" % DUAL_SERIAL_B)
        self.assertTrue(os.path.exists(healthy_path))
        self.assertTrue(os.path.exists(damaged_path))

        healthy = OggVorbis(healthy_path)
        self.assertEqual(
            healthy["REPLAYGAIN_TRACK_GAIN"], ["-3.50 dB"])
        last_page = None
        with open(healthy_path, "rb") as handle:
            while True:
                try:
                    last_page = OggPage(handle)
                except EOFError:
                    break
        self.assertTrue(last_page.last)
        self.assertEqual(last_page.sequence, 5)

        damaged = OggVorbis(damaged_path)
        self.assertEqual(
            damaged["REPLAYGAIN_TRACK_GAIN"], ["+1.25 dB"])
