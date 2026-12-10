"""Tests for the validation CLI (python -m src.validate)."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "src.validate", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_exits_zero_and_reports_pass():
    proc = run_cli()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "RESULT: PASS" in proc.stdout
    assert "7/7 Sigma files valid" in proc.stdout
    assert "7/7 Sigma rules converted to SPL" in proc.stdout
    assert "True positives: 4/4" in proc.stdout
    assert "False positives: 0" in proc.stdout


def test_cli_write_spl_regenerates_spl_files():
    proc = run_cli("--write-spl")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for stem in (
        "ssh_brute_force", "port_scan", "beaconing", "dns_tunneling",
        "credential_stuffing", "suspicious_powershell", "impossible_travel",
    ):
        spl = ROOT / "rules" / "sigma-spl" / f"{stem}.spl"
        assert spl.exists()
        assert spl.stat().st_size > 0
