"""Verify the documented CLI entry points resolve from the backend directory."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("script", ["seed_demo.py", "vm_import_weekly.py", "vm_seed_estates.py"])
def test_operator_cli_help(script):
    result = subprocess.run([sys.executable, f"scripts/{script}", "--help"], cwd=BACKEND, env=os.environ,
                            capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout
