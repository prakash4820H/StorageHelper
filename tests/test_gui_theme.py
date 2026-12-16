"""Light-theme contrast and formatting checks for the GUI."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from storage_helper.gui import (ACCENT, BG, FG, FIELD, MUTED, PANEL, PANEL_2, PRIMARY_FG,
                                RISK_COLORS, RISK_TEXT, SECONDARY, SELECTED, WARN_TEXT, _fmt_time)


def _luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i:i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class ThemeContrastTests(unittest.TestCase):
    def test_text_pairs_meet_wcag_aa(self):
        pairs = {
            "body": (FG, BG),
            "muted on page": (MUTED, BG),
            "muted on panel": (MUTED, PANEL),
            "muted on toolbar": (MUTED, PANEL_2),
            "table text": (FG, FIELD),
            "button text": (FG, SECONDARY),
            "accent button": (PRIMARY_FG, ACCENT),
            "selected row": (FG, SELECTED),
            "warning text": (WARN_TEXT, BG),
        }
        for name, (fg, bg) in pairs.items():
            with self.subTest(name=name):
                self.assertGreaterEqual(contrast(fg, bg), 4.5, f"{name}: {fg} on {bg}")

    def test_risk_rows_are_readable(self):
        for risk, bg in RISK_COLORS.items():
            with self.subTest(risk=risk):
                self.assertGreaterEqual(contrast(RISK_TEXT[risk], bg), 4.5)

    def test_quarantine_time_is_human_readable(self):
        self.assertEqual(_fmt_time("2026-12-07T08:24:31.229989+00:00")[:16].count(":"), 1)
        self.assertIn("2026-12-07", _fmt_time("2026-12-07T08:24:31+00:00"))
        self.assertEqual(_fmt_time("not a date"), "not a date")
        self.assertEqual(_fmt_time(""), "")


if __name__ == "__main__":
    unittest.main()
