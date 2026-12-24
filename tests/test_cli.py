#!/usr/bin/env python3
"""End-to-end tests for bin/eng-cert across KTI2 (Rev 2 vs Rev 3.4) and unseen HX-200 (Draft A vs Rev B)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLI = ROOT / "bin" / "eng-cert"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_check_spec_meta_theorems_zero_sorry():
    res = _run_cli("check-spec")
    assert res.returncode == 0, res.stderr + res.stdout
    assert "does not depend on any axioms" in res.stdout


def test_kti2_rev34_qualified(tmp_path):
    cert = tmp_path / "Kti2Cert.lean"
    res = _run_cli(
        "verify",
        "--charter", "evidence/kti2_charter.json",
        "--evidence", "evidence/kti2_rev34.json",
        "--out-cert", str(cert),
        "--json",
    )
    assert res.returncode == 0, res.stderr + res.stdout
    data = json.loads(res.stdout)
    assert data["status"] == "QUALIFIED"
    assert data["kernel_verified"] is True
    assert data["axioms"] == []
    assert data["open_obligations"] == []
    assert cert.is_file()


def test_kti2_rev2_withheld():
    res = _run_cli(
        "verify",
        "--charter", "evidence/kti2_charter.json",
        "--evidence", "evidence/kti2_rev2.json",
        "--json",
    )
    assert res.returncode == 2
    data = json.loads(res.stdout)
    assert data["status"] == "WITHHELD"
    assert data["kernel_verified"] is True
    assert len(data["open_obligations"]) == 8
    assert any("cryo_4K_70K" in ob for ob in data["open_obligations"])
    assert any("776734" in ob for ob in data["open_obligations"])


def test_unseen_hx200_rev_b_qualified():
    res = _run_cli(
        "verify",
        "--charter", "examples/hx200_flange/hx200_charter.json",
        "--evidence", "examples/hx200_flange/hx200_rev_b.json",
        "--json",
    )
    assert res.returncode == 0, res.stderr + res.stdout
    data = json.loads(res.stdout)
    assert data["status"] == "QUALIFIED"
    assert data["kernel_verified"] is True
    assert data["axioms"] == []


def test_unseen_hx200_draft_a_withheld():
    res = _run_cli(
        "verify",
        "--charter", "examples/hx200_flange/hx200_charter.json",
        "--evidence", "examples/hx200_flange/hx200_draft_a.json",
        "--json",
    )
    assert res.returncode == 2
    data = json.loads(res.stdout)
    assert data["status"] == "WITHHELD"
    assert data["kernel_verified"] is True
    assert len(data["open_obligations"]) == 5
    assert any("hydrotest_1p5x_60bar" in ob for ob in data["open_obligations"])
    assert any("staticCollisions=1" in ob for ob in data["open_obligations"])
    assert any("M16_stud_Belleville_OD31p5" in ob for ob in data["open_obligations"])
    assert any("hx200_draft_a_static_ccx" in ob for ob in data["open_obligations"])
    assert any("[DOC]" in ob for ob in data["open_obligations"])


def test_tamper_drop_mode_refused(tmp_path):
    ev = json.loads((ROOT / "examples/hx200_flange/hx200_rev_b.json").read_text(encoding="utf-8"))
    ev["modeChecks"] = [m for m in ev["modeChecks"] if m["mode"] != "hydrotest_1p5x_60bar"]
    tampered = tmp_path / "tampered.json"
    tampered.write_text(json.dumps(ev), encoding="utf-8")
    res = _run_cli(
        "verify",
        "--charter", "examples/hx200_flange/hx200_charter.json",
        "--evidence", str(tampered),
        "--json",
    )
    assert res.returncode == 2
    data = json.loads(res.stdout)
    assert data["status"] == "WITHHELD"
    assert data["kernel_verified"] is True
    assert data["open_obligations"] == ["[MODE] Required operating mode missing or failed: hydrotest_1p5x_60bar"]
