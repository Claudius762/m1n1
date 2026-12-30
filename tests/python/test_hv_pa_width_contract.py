# SPDX-License-Identifier: MIT
"""Source contracts for hv_pa_read/hv_pa_write width handling.

hv_pa_read used to handle only widths 4 and 5 (16 and 32 bytes) while
hv_pa_write handled 4, 5 and 6. Width 6 (64 bytes, HV_MAX_RW_SIZE) was
refused on read even though val[] has HV_MAX_RW_WORDS == 8 words of room.
These checks keep both directions on the same 4..6 loop, within the
capacity limit, and keep invalid widths refused.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
VM = (ROOT / "src" / "hv_vm.c").read_text(encoding="utf-8")
HV = (ROOT / "src" / "hv.h").read_text(encoding="utf-8")


def function_body(source, name):
    start = source.index("bool %s(" % name)
    end = source.index("\n}\n", start) + len("\n}\n")
    return source[start:end]


def width_cases(body):
    start = body.index("switch (width) {")
    end = body.index("default:", start)
    return body[start:end]


class HvPaWidthContractTests(unittest.TestCase):
    def test_read_supports_widths_4_to_6_with_shared_loop(self):
        cases = width_cases(function_body(VM, "hv_pa_read"))
        self.assertRegex(cases, r"case 4:\s*\n\s*case 5:\s*\n\s*case 6:")
        for width in (4, 5, 6):
            self.assertIn("case %d:" % width, cases)
        self.assertIn("for (u64 i = 0; i < (1UL << (width - 3)); i++)", cases)
        self.assertEqual(cases.count("val[i] = read64(addr + 8 * i);"), 1)
        # The old unrolled width-5 path must not come back.
        self.assertNotIn("val[3] = read64(addr + 24);", cases)

    def test_write_supports_widths_4_to_6_with_shared_loop(self):
        cases = width_cases(function_body(VM, "hv_pa_write"))
        self.assertRegex(cases, r"case 4:\s*\n\s*case 5:\s*\n\s*case 6:")
        for width in (4, 5, 6):
            self.assertIn("case %d:" % width, cases)
        self.assertIn("for (u64 i = 0; i < (1UL << (width - 3)); i++)", cases)
        self.assertEqual(cases.count("write64(addr + 8 * i, val[i]);"), 1)

    def test_width_6_fits_val_capacity(self):
        size = re.search(r"#define HV_MAX_RW_SIZE\s+(\d+)", HV)
        self.assertIsNotNone(size)
        self.assertEqual(int(size.group(1)), 64)
        self.assertIn("#define HV_MAX_RW_WORDS (HV_MAX_RW_SIZE >> 3)", HV)
        words_for_width_6 = 1 << (6 - 3)
        self.assertEqual(words_for_width_6, 8)
        self.assertLessEqual(words_for_width_6, 64 >> 3)

    def test_invalid_widths_are_still_refused(self):
        for name in ("hv_pa_read", "hv_pa_write"):
            body = function_body(VM, name)
            default = body[body.index("default:"):]
            self.assertIn("unsupported", default)
            self.assertRegex(default, r"exc_guard = GUARD_OFF;\s*\n\s*return false;")


if __name__ == "__main__":
    unittest.main()
