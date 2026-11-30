"""PyInstaller entry point: CLI when args are given, GUI otherwise."""
from __future__ import annotations
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if len(sys.argv) > 1:
    from storage_helper.__main__ import main
    raise SystemExit(main())
from storage_helper.gui import main as gui_main
gui_main()
