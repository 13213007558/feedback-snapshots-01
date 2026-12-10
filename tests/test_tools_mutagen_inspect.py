
import os
import glob

from tests.test_tools import _TTools
from tests import get_temp_empty


class TMutagenInspect(_TTools):

    TOOL_NAME = u"mutagen-inspect"

    def test_basic(self):
        base = os.path.join('tests', 'data')
        self.paths = glob.glob(os.path.join(base, "empty*"))
        self.paths += glob.glob(os.path.join(base, "silence-*"))

        for path in self.paths:
            res, out = self.call(path)
            self.failIf(res)
            self.failUnless(out.strip())
            self.failIf("Unknown file type" in out)
            self.failIf("Errno" in out)

    def test_multiplexed_damaged_shows_all_stream_gains(self):
        from tests.test_ogg import (
            build_dual_ogg_carrier, DUAL_SERIAL_A, DUAL_SERIAL_B)

        filename = get_temp_empty(".ogg")
        try:
            with open(filename, "wb") as handle:
                handle.write(build_dual_ogg_carrier(
                    order="roundrobin-b",
                    damage=(DUAL_SERIAL_B, "tail-cut")))

            ret, out, err = self.call2(filename)
            self.assertEqual(ret, 0, msg=err)
            # The complete successor stream's gain label is visible even
            # though the other stream's last page is damaged.
            self.assertIn("-3.50 dB", out)
            self.assertIn("+1.25 dB", out)
            # The corrupt page is attributed to its logical stream.
            self.assertIn("damaged Ogg page", out)
            self.assertIn("0x%08x" % DUAL_SERIAL_B, out)
            self.assertNotIn("Ogg stream scan unavailable", out)
        finally:
            os.unlink(filename)
