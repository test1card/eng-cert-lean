#!/usr/bin/env python3
"""End-to-end tests across 3 independent engineering domains (v3.1 — named STEP parts,
zero hand-typed CAD measurements, and CalculiX .inp element/boundary coverage audit).
"""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engcert.pipeline import audit_case

CLI = ROOT / "bin" / "eng-cert"
FEMIS_ROOT = Path("/home/vladimir/projects/femis-skill")
CACHE_DIR = ROOT / ".eng-cert-cache"


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _load_abs_case(case_rel: str, tmp_path: Path) -> tuple[dict, Path]:
    src = ROOT / case_rel
    raw = json.loads(src.read_text(encoding="utf-8"))
    base = src.parent
    if raw["geometry"].get("stepPath"):
        raw["geometry"]["stepPath"] = str((base / raw["geometry"]["stepPath"]).resolve())
    for r in raw.get("runs", []):
        r["path"] = str((base / r["path"]).resolve())
    for g in raw.get("gciStudies", []):
        for key in ("finePath", "medPath", "coarsePath"):
            g[key] = str((base / g[key]).resolve())
    for a in raw.get("artifacts", []):
        if a.get("jsonPath"):
            a["jsonPath"] = str((base / a["jsonPath"]).resolve())
    return raw, tmp_path / "case.json"


def _build_mutated_step(out_step: Path, mode: str) -> None:
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    assert freecad, "freecadcmd must be installed"
    script = out_step.parent / f"make_{mode}.py"
    script.write_text(
        f"""
import math, FreeCAD, Import, Part
from FreeCAD import Vector

doc = FreeCAD.newDocument("mut")
objs = []
def add_part(name, shape):
    o = doc.addObject("Part::Feature", name)
    o.Label = name
    o.Shape = shape
    objs.append(o)

add_part("Pipe_Neck", Part.makeCylinder(57.0, 120.0, Vector(0, 0, 0)).cut(Part.makeCylinder(47.0, 120.0, Vector(0, 0, 0))))
flange = Part.makeCylinder(110.0, 24.0, Vector(0, 0, 120.0)).cut(Part.makeCylinder(47.0, 24.0, Vector(0, 0, 120.0)))
bcd_r = 85.0
for k in range(4):
    ang = k * math.pi / 2.0
    bx, by = bcd_r * math.cos(ang), bcd_r * math.sin(ang)
    flange = flange.cut(Part.makeCylinder(9.0, 24.0, Vector(bx, by, 120.0)))
add_part("Main_Flange", flange)
add_part("Gasket", Part.makeCylinder(70.0, 3.0, Vector(0, 0, 144.0)).cut(Part.makeCylinder(47.0, 3.0, Vector(0, 0, 144.0))))
cover = Part.makeCylinder(110.0, 24.0, Vector(0, 0, 147.0))
for k in range(4):
    ang = k * math.pi / 2.0
    bx, by = bcd_r * math.cos(ang), bcd_r * math.sin(ang)
    cover = cover.cut(Part.makeCylinder(9.0, 24.0, Vector(bx, by, 147.0)))
add_part("Blind_Cover", cover)

for k in range(4):
    ang = k * math.pi / 2.0
    r = 76.0 if ("{mode}" == "collision" and k == 0) else bcd_r
    bx, by = r * math.cos(ang), r * math.sin(ang)
    if "{mode}" == "detached" and k == 0:
        washer = Part.makeCylinder(17.0, 4.0, Vector(bx + 35.0, by, 175.0)).cut(
            Part.makeCylinder(8.5, 4.0, Vector(bx + 35.0, by, 175.0))
        )
    else:
        washer = Part.makeCylinder(17.0, 4.0, Vector(bx, by, 171.0)).cut(
            Part.makeCylinder(8.5, 4.0, Vector(bx, by, 171.0))
        )
    add_part(f"Washer_{{k+1:02d}}", washer)
    shank = Part.makeCylinder(8.0, 63.0, Vector(bx, by, 112.0))
    head = Part.makeCylinder(13.0, 12.0, Vector(bx, by, 175.0))
    nut = Part.makeCylinder(13.0, 12.0, Vector(bx, by, 108.0))
    add_part(f"Bolt_M16_{{k+1:02d}}", shank.fuse(head).fuse(nut))

doc.recompute()
Import.export(objs, {str(out_step)!r})
FreeCAD.closeDocument(doc.Name)
""",
        encoding="utf-8",
    )
    proc = subprocess.run([freecad, str(script)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and out_step.is_file(), proc.stdout + proc.stderr


def test_check_spec_v3_all_six_theorems():
    res = _run_cli("check-spec")
    assert res.returncode == 0, res.stderr + res.stdout
    for thm in (
        "EngCert.qualified_modes_backed_by_satisfied_requirements",
        "EngCert.qualified_unifies_all_revisions",
        "EngCert.qualified_requires_distinct_gci_meshes",
        "EngCert.qualified_cross_solver_truly_independent",
        "EngCert.qualified_forbids_unauthorized_detached",
        "EngCert.diagnose_iff_qualified",
    ):
        assert thm in res.stdout
    assert "sorryAx" not in res.stdout


def test_domain1_cantilever_beam_live_gmsh_ccx(tmp_path):
    cert = tmp_path / "BeamCert.lean"
    r_ok = _run_cli("audit", "cases/cantilever_beam_ok.json", "--out-cert", str(cert), "--json")
    assert r_ok.returncode == 0, r_ok.stderr + r_ok.stdout
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["verdict"] == "GO"
    assert d_ok["kernel_verified"] is True
    assert d_ok["extraction"]["step"]["total_volume_mm3"] == 40000.0
    assert cert.is_file()

    r_bad = _run_cli("audit", "cases/cantilever_beam_bad.json", "--json")
    assert r_bad.returncode == 2
    d_bad = json.loads(r_bad.stdout)
    assert d_bad["verdict"] == "NO-GO"
    obs = d_bad["open_obligations"]
    assert any("R1_reaction_balance" in ob for ob in obs)
    assert any("R2_tip_deflection_limit" in ob for ob in obs)
    assert any("R3_gauge_mises_below_yield" in ob for ob in obs)
    assert any("R5_step_mass_parity" in ob for ob in obs)


def test_sabotage_inp_cherrypicked_elset_and_partial_rf_caught(tmp_path):
    """Anti-gaming test: shrinking E_GAUGE to 5 elements or cutting RF boundary set MUST trigger NO-GO."""
    cfg, cfile = _load_abs_case("cases/cantilever_beam_ok.json", tmp_path)
    orig_dat = Path(cfg["runs"][0]["path"])
    for suffix in (".dat", ".sta", ".log", ".inp"):
        shutil.copy2(orig_dat.with_suffix(suffix), tmp_path / f"tampered{suffix}")

    # Attack 1: shrink E_GAUGE in .inp to just 5 elements (< 1 permille coverage)
    inp_p = tmp_path / "tampered.inp"
    inp_text = inp_p.read_text(encoding="utf-8")
    before, after = inp_text.split("*ELSET, ELSET=E_GAUGE\n", 1)
    rest = after[after.index("\n*"):]
    inp_p.write_text(before + "*ELSET, ELSET=E_GAUGE\n1, 2, 3, 4, 5\n" + rest.lstrip("\n"), encoding="utf-8")

    cfg1 = copy.deepcopy(cfg)
    cfg1["runs"][0]["path"] = str(tmp_path / "tampered.dat")
    cfile.write_text(json.dumps(cfg1), encoding="utf-8")
    r1 = _run_cli("audit", str(cfile), "--json")
    assert r1.returncode == 2
    d1 = json.loads(r1.stdout)
    assert any("R7_stress_elset_coverage" in ob for ob in d1["open_obligations"]), d1["open_obligations"]

    # Attack 2: print RF on a subset N_HALF_ROOT instead of full N_ROOT (*BOUNDARY)
    inp_p2 = tmp_path / "tampered2.inp"
    for suffix in (".dat", ".sta", ".log"):
        shutil.copy2(orig_dat.with_suffix(suffix), tmp_path / f"tampered2{suffix}")
    inp_text2 = inp_text.replace(
        "*NODE PRINT, NSET=N_ROOT, TOTALS=ONLY",
        "*NSET, NSET=N_HALF_ROOT\n1\n*NODE PRINT, NSET=N_HALF_ROOT, TOTALS=ONLY",
    )
    inp_p2.write_text(inp_text2, encoding="utf-8")

    cfg2 = copy.deepcopy(cfg)
    cfg2["runs"][0]["path"] = str(tmp_path / "tampered2.dat")
    cfile.write_text(json.dumps(cfg2), encoding="utf-8")
    r2 = _run_cli("audit", str(cfile), "--json")
    assert r2.returncode == 2
    d2 = json.loads(r2.stdout)
    assert any("R8_rf_covers_all_boundaries" in ob for ob in d2["open_obligations"]), d2["open_obligations"]


def test_hand_typed_cad_measurements_rejected_fail_closed(tmp_path):
    """Pipeline MUST reject unhashed hand-typed geometry.measurements whenever stepPath is used."""
    cfg, cfile = _load_abs_case("cases/hx200_rev_b.json", tmp_path)
    cfg["geometry"]["measurements"] = {"fake_hand_typed_gap_um": 9999}
    cfile.write_text(json.dumps(cfg), encoding="utf-8")
    with pytest.raises(ValueError, match="Hand-typed geometry.measurements is forbidden"):
        audit_case(cfile)


def test_init_scanner_discovers_artifacts_and_fails_closed_until_confirmed(tmp_path):
    """`eng-cert init` discovers STEP, CCX/MAPDL runs, GCI triplets, and audit JSONs,
    and refuses `audit` until all `__CONFIRM_FROM_TZ__` targets are explicitly frozen."""
    out_beam = tmp_path / "beam_draft.json"
    r_b = _run_cli("init", "examples/cantilever_beam", "--out", str(out_beam))
    assert r_b.returncode == 0, r_b.stderr + r_b.stdout
    d_b = json.loads(out_beam.read_text(encoding="utf-8"))
    assert len(d_b["runs"]) >= 4
    assert len(d_b["gciStudies"]) == 1
    assert d_b["_scan_summary"]["unconfirmed_targets_count"] > 0
    with pytest.raises(ValueError, match="__CONFIRM_FROM_TZ__"):
        audit_case(out_beam)

    out_hx = tmp_path / "hx_draft.json"
    r_h = _run_cli("init", "examples/hx200_flange", "--out", str(out_hx))
    assert r_h.returncode == 0, r_h.stderr + r_h.stdout
    d_h = json.loads(out_hx.read_text(encoding="utf-8"))
    assert len(d_h["gciStudies"]) == 1
    assert len(d_h["artifacts"]) >= 2
    assert any(req["type"] == "crossSolver" for req in d_h["charter"]["requirements"])


def test_domain2_hx200_flange_named_step_go_and_nogo(tmp_path):
    cert = tmp_path / "Hx200Cert.lean"
    r_ok = _run_cli("audit", "cases/hx200_rev_b.json", "--out-cert", str(cert), "--json")
    assert r_ok.returncode == 0, r_ok.stderr + r_ok.stdout
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["verdict"] == "GO"
    assert d_ok["kernel_verified"] is True
    assert cert.is_file()

    r_bad = _run_cli("audit", "cases/hx200_draft_a.json", "--json")
    assert r_bad.returncode == 2
    d_bad = json.loads(r_bad.stdout)
    assert d_bad["verdict"] == "NO-GO"
    assert d_bad["extraction"]["step"]["static_collisions"] == 4
    coll_pairs = {(c["part_i"], c["part_j"]) for c in d_bad["extraction"]["step"]["collisions"]}
    assert ("Pipe_Neck", "Bolt_M16_01") in coll_pairs


def test_domain2_real_step_sabotage_collision_and_detached_named(tmp_path):
    for mode, expected_tag in (("collision", "staticCollisions="), ("detached", "Washer_01")):
        cfg, cfile = _load_abs_case("cases/hx200_rev_b.json", tmp_path)
        bad_step = tmp_path / f"hx200_{mode}.step"
        _build_mutated_step(bad_step, mode)
        cfg["geometry"]["stepPath"] = str(bad_step)
        cfile.write_text(json.dumps(cfg), encoding="utf-8")
        res = _run_cli("audit", str(cfile), "--json")
        assert res.returncode == 2
        data = json.loads(res.stdout)
        assert data["verdict"] == "NO-GO"
        assert any(expected_tag in ob for ob in data["open_obligations"]), data["open_obligations"]


@pytest.mark.skipif(not (FEMIS_ROOT / "open-cryostat-demo/cad/cryostat_open.step").is_file(), reason="local dataset absent")
def test_domain3_open_cryostat_catches_cad_and_marginal_gci():
    r_raw = _run_cli("audit", "cases/open_cryostat_raw.json", "--cache-dir", str(CACHE_DIR), "--json")
    assert r_raw.returncode == 2
    d_raw = json.loads(r_raw.stdout)
    assert len(d_raw["open_obligations"]) == 3

    r_sm = _run_cli("audit", "cases/open_cryostat_smoothed.json", "--cache-dir", str(CACHE_DIR), "--json")
    assert r_sm.returncode == 2
    d_sm = json.loads(r_sm.stdout)
    assert any("Unauthorized detached part" in ob for ob in d_sm["open_obligations"])
    assert any("GciStatus.marginal" in ob for ob in d_sm["open_obligations"])


@pytest.mark.skipif(not (FEMIS_ROOT / "cryo-k-meter-v2/cad/kti2_full_assembly.step").is_file(), reason="local dataset absent")
def test_domain3_kti2_rev2_nogo_and_rev34_go():
    r2 = _run_cli("audit", "cases/kti2_rev2.json", "--json")
    assert r2.returncode == 2
    d2 = json.loads(r2.stdout)
    assert d2["verdict"] == "NO-GO"
    assert len(d2["open_obligations"]) >= 12

    r34 = _run_cli("audit", "cases/kti2_rev34.json", "--cache-dir", str(CACHE_DIR), "--json")
    assert r34.returncode == 0, r34.stderr + r34.stdout
    d34 = json.loads(r34.stdout)
    assert d34["verdict"] == "GO"
    assert d34["kernel_verified"] is True
    assert d34["extraction"]["step"]["total_solids"] == 805
    assert d34["extraction"]["step"]["static_collisions"] == 0
