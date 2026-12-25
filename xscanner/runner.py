"""Runs an external scanner binary with a timeout and logs its output."""
from __future__ import annotations

import subprocess
import time
from pathlib import Path


def run_command(cmd: list[str], log_path: Path, timeout: float | None) -> tuple[int | None, str, float]:
    """Return (returncode, status, seconds). status is ok, timeout or missing."""
    start = time.monotonic()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "wb") as log:
        try:
            proc = subprocess.run(
                cmd,
                stdout=log,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                timeout=timeout or None,
            )
            return proc.returncode, "ok", time.monotonic() - start
        except subprocess.TimeoutExpired:
            return None, "timeout", time.monotonic() - start
        except FileNotFoundError:
            return None, "missing", time.monotonic() - start
