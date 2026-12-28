#!/usr/bin/env python3
"""Red-Team regression suite (v4.1) proving EVERY Carbon v3.1 AND Astra v4.0.1 exploit is blocked.

Includes explicit regressions for all 8 Astra P0 findings + key P1 findings:
  RT1-RT12: Carbon v3.1 & mechdfx standard_ref regressions.
  RT13 (P0-1): manifest cannot override `volTolMm3`, `extractMetrics`, or inject negative `singleLayerAuditJson`.
  RT14 (P0-2): 700 N `.inp` + 500 N `.dat` mix attack fails closed (`dat_sha256` mismatch), plus missing `.inp`/`.sta`.
  RT15 (P0-3): Truncating `beam_static_fine.dat` to 1 stress line collapses `stress_elset_coverage_permille` to 0 -> NO-GO.
  RT16 (P0-4): 16 overlapping cubes (120 collisions -> ZERO [:100] truncation!) + tampered cache rejected.
  RT17 (P0-5): GCI with broken medium/coarse `.log` or mismatched `unitSystem` -> NO-GO.
  RT18 (P0-6): Coherent power & frequency scaling across all 3 unit systems (`SI`, `MM_N_tonne_s`, `MM_N_kg_ms`).
  RT19 (P0-7): `"FILE_MISSING"` == `"FILE_MISSING"` rejected + rogue `"ZZ 999"` in `bom_items[].standard_ref` caught
               even when top-level `cited_standards` is clean!
  RT20 (P0-8): Physics mode `"seismic_3g"` CANNOT be closed by `rkdPackage` or `runUnitSystem`.
  RT21 (P1): Strict JSON rejects duplicate keys and string `"false"` booleans; `--expected-charter-sha256` rejects mismatch.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engcert.fem_extractor import extract_solver_run
from engcert.pipeline import audit_project, load_strict_json
from engcert.rkd_extractor import extract_rkd_package
from engcert.step_extractor import extract_step_evidence


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _abs_beam_files(tmp_path: Path) -> tuple[dict, dict, Path, Path]:
    c_src = ROOT / "cases" / "cantilever_beam" / "charter.json"
    m_src = ROOT / "cases" / "cantilever_beam" / "manifest_ok.json"
    base = m_src.parent
    charter = json.loads(c_src.read_text(encoding="utf-8"))
    manifest = json.loads(m_src.read_text(encoding="utf-8"))
    manifest["geometry"]["stepPath"] = str((base / manifest["geometry"]["stepPath"]).resolve())
    for r in manifest["runs"]:
        r["path"] = str((base / r["path"]).resolve())
        r["meshManifestPath"] = str((base / r["meshManifestPath"]).resolve())
    for g in manifest["gciStudies"]:
        for k in ("finePath", "medPath", "coarsePath", "meshManifestPath", "medMeshManifestPath", "coarseMeshManifestPath"):
            g[k] = str((base / g[k]).resolve())
    c_out = tmp_path / "charter.json"
    m_out = tmp_path / "manifest.json"
    c_out.write_text(json.dumps(charter, indent=2), encoding="utf-8")
    m_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return charter, manifest, c_out, m_out


def test_rt1_unlinked_solver_run_fails_closed(tmp_path):
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    del mf["runs"][0]["meshManifestPath"]
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("cadHashMatch=false" in ob for ob in rep["open_obligations"])


def test_rt2_post_mesh_inp_tampering_breaks_manifest_link(tmp_path):
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    orig_dat = Path(mf["runs"][0]["path"])
    for ext in (".dat", ".inp", ".sta", ".log"):
        shutil.copy2(orig_dat.with_suffix(ext), tmp_path / f"tampered{ext}")
    inp_p = tmp_path / "tampered.inp"
    inp_p.write_text(inp_p.read_text(encoding="utf-8") + "** tampered\n", encoding="utf-8")
    mf["runs"][0]["path"] = str(tmp_path / "tampered.dat")
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("cadHashMatch=false" in ob for ob in rep["open_obligations"])


def test_rt3_unclosed_topods_shell_step_caught_as_invalid_solid(tmp_path):
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    assert freecad
    open_step = tmp_path / "open_shell.step"
    sp = tmp_path / "make_open.py"
    sp.write_text(
        f"import Part\nbox = Part.makeBox(50.0, 20.0, 10.0)\n"
        f"shell = Part.Shell(box.Faces[:5])\nshell.exportStep({str(open_step)!r})\n",
        encoding="utf-8",
    )
    proc = subprocess.run([freecad, str(sp)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and open_step.is_file()
    ev = extract_step_evidence(open_step)
    assert ev["total_solids"] == 0 and ev["invalid_solids"] >= 1


def test_rt4_rt5_rt6_multistep_freq0_and_rf_ordering_attacks(tmp_path):
    _, mf, _, _ = _abs_beam_files(tmp_path)
    orig_dat = Path(mf["runs"][0]["path"])
    orig_inp_text = orig_dat.with_suffix(".inp").read_text(encoding="utf-8")

    def _copy_run(stem: str, new_inp: str, dat_override: str | None = None) -> dict:
        for ext in (".dat", ".sta", ".log"):
            shutil.copy2(orig_dat.with_suffix(ext), tmp_path / f"{stem}{ext}")
        if dat_override is not None:
            (tmp_path / f"{stem}.dat").write_text(dat_override, encoding="utf-8")
        (tmp_path / f"{stem}.inp").write_text(new_inp, encoding="utf-8")
        rec, _ = extract_solver_run(
            {"runId": stem, "mode": "static_500N", "unitSystem": "MM_N_tonne_s", "path": str(tmp_path / f"{stem}.dat")},
            base_dir=tmp_path,
        )
        return {m["key"]: m["value"] for m in rec["metrics"]}

    head, step_body = orig_inp_text.split("*STEP\n", 1)
    ms_inp = (
        head
        + "*ELSET, ELSET=E_TINY\n1, 2, 3, 4, 5\n"
        + "*STEP\n*STATIC\n*EL PRINT, ELSET=EALL\nS\n*END STEP\n"
        + "*STEP\n"
        + step_body.replace("*EL PRINT, ELSET=E_GAUGE", "*EL PRINT, ELSET=E_TINY")
    )
    assert _copy_run("atk_multistep", ms_inp)["stress_elset_coverage_permille"] < 10

    freq0_inp = orig_inp_text.replace("*EL PRINT, ELSET=E_GAUGE", "*EL PRINT, ELSET=E_GAUGE, FREQUENCY=0")
    assert "stress_elset_coverage_permille" not in _copy_run("atk_freq0", freq0_inp)

    rf_inp = orig_inp_text.replace(
        "*NODE PRINT, NSET=N_ROOT, TOTALS=ONLY\nRF",
        "*NSET, NSET=N_TINY\n1\n*NODE PRINT, NSET=N_ROOT, TOTALS=ONLY\nRF\n*NODE PRINT, NSET=N_TINY, TOTALS=ONLY\nRF",
    )
    dat_text = orig_dat.read_text(encoding="utf-8") + "\n total force (fx,fy,fz) for set N_TINY and time  0.1000000E+01\n\n  0.000000E+00  0.000000E+00  5.000000E+02\n"
    assert _copy_run("atk_rf_order", rf_inp, dat_override=dat_text)["rf_boundary_coverage_permille"] < 100


def test_rt7_missing_ccx_log_or_inp_or_sta_marks_incomplete(tmp_path):
    _, mf, _, _ = _abs_beam_files(tmp_path)
    orig_dat = Path(mf["runs"][0]["path"])
    for omit in (".log", ".inp", ".sta"):
        sub = tmp_path / f"omit_{omit.lstrip('.')}"
        sub.mkdir()
        for ext in (".dat", ".inp", ".sta", ".log"):
            if ext != omit:
                shutil.copy2(orig_dat.with_suffix(ext), sub / f"run{ext}")
        rec, prov = extract_solver_run(
            {"runId": "r", "mode": "static_500N", "unitSystem": "MM_N_tonne_s", "path": str(sub / "run.dat")},
            base_dir=sub,
        )
        assert omit in prov["missingCcxRoles"]
        assert rec["runCompleted"] is False


def test_rt8_negative_buckling_factor_preserved(tmp_path):
    out_p = tmp_path / "neg_buckle.out"
    out_p.write_text(
        " | Ansys MAPDL 2026 R1 |\n ANTYPE,BUCKLE\n"
        " *GET  BF1   FROM  ACTI  ITEM=SET   FREQ  VALUE= -0.420000000\n"
        " *GET  BF2   FROM  ACTI  ITEM=SET   FREQ  VALUE=  8.500000000\n"
        " NUMBER OF WARNING MESSAGES ENCOUNTERED=          0\n"
        " NUMBER OF ERROR   MESSAGES ENCOUNTERED=          0\n RUN COMPLETED\n",
        encoding="utf-8",
    )
    rec, _ = extract_solver_run(
        {"runId": "neg_b", "mode": "buckling", "unitSystem": "SI_m_kg_s", "path": str(out_p)},
        base_dir=tmp_path,
    )
    ms = {m["key"]: m["value"] for m in rec["metrics"]}
    assert ms["has_negative_buckling"] == 1
    assert ms["min_signed_buckling_sf_milli"] == -420
    assert ms["buckling_sf_milli"] == 8500


def test_rt9_and_rt13_all_manifest_overrides_and_negative_single_layer_rejected(tmp_path):
    """P0-1: manifest CANNOT set volTolMm3, contactTolMm, extractMetrics, singleLayerAuditKey, or negative pct."""
    ch, mf, c_p, m_p = _abs_beam_files(tmp_path)

    for bad_geom_key, bad_val in (
        ("precomputedCad", {"cadHash": "x"}),
        ("allowedCollisionPairs", [["A", "B"]]),
        ("measurements", {"fake_um": 999}),
        ("volTolMm3", 1000000.0),
        ("contactTolMm", 50.0),
    ):
        mf2 = copy.deepcopy(mf)
        mf2["geometry"][bad_geom_key] = bad_val
        m_p.write_text(json.dumps(mf2), encoding="utf-8")
        with pytest.raises(ValueError, match="Forbidden"):
            audit_project(c_p, m_p)

    for bad_run_key in ("massUnitToG", "modeIndex", "includeSiblings", "cadHashOverride", "singleLayerWallPct", "singleLayerAuditKey"):
        mf2 = copy.deepcopy(mf)
        mf2["runs"][0][bad_run_key] = 1
        m_p.write_text(json.dumps(mf2), encoding="utf-8")
        with pytest.raises(ValueError, match="Forbidden"):
            audit_project(c_p, m_p)

    # Negative singleLayerAuditJson value (-99) MUST raise ValueError (never clamp to 0!)
    bad_sl = tmp_path / "bad_sl.json"
    bad_sl.write_text(json.dumps({"pct": -99}), encoding="utf-8")
    ch2 = copy.deepcopy(ch)
    ch2["runAuditPolicies"] = {"beam_static_fine": {"singleLayerAuditKey": ["pct"]}}
    mf2 = copy.deepcopy(mf)
    mf2["runs"][0]["singleLayerAuditJson"] = str(bad_sl)
    c_p.write_text(json.dumps(ch2), encoding="utf-8")
    m_p.write_text(json.dumps(mf2), encoding="utf-8")
    with pytest.raises(ValueError, match="Out-of-range single_layer_pct"):
        audit_project(c_p, m_p)

    # Manifest extractMetrics override MUST raise ValueError
    mf3 = copy.deepcopy(mf)
    mf3["artifacts"] = [{"artifactId": "a", "mode": "static_500N", "jsonPath": str(bad_sl), "extractMetrics": {"x": {"keys": ["pct"], "scale": 2000}}}]
    c_p.write_text(json.dumps(ch), encoding="utf-8")
    m_p.write_text(json.dumps(mf3), encoding="utf-8")
    with pytest.raises(ValueError, match="Forbidden unverified field 'extractMetrics'"):
        audit_project(c_p, m_p)


def test_rt14_p0_2_mixed_700N_inp_with_500N_dat_blocked(tmp_path):
    """P0-2 (Astra exploit): pairing 700 N .inp + its mesh_manifest with 500 N .dat MUST return NO-GO!"""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    orig_500 = Path(mf["runs"][0]["path"])
    orig_700 = orig_500.with_name("beam_static_overloaded.dat")

    mix = tmp_path / "mixed"
    mix.mkdir()
    shutil.copy2(orig_500, mix / "beam_static_fine.dat")
    shutil.copy2(orig_500.with_suffix(".sta"), mix / "beam_static_fine.sta")
    shutil.copy2(orig_500.with_suffix(".log"), mix / "beam_static_fine.log")
    shutil.copy2(orig_700.with_suffix(".inp"), mix / "beam_static_fine.inp")
    shutil.copy2(orig_700.with_name("beam_static_overloaded_mesh_manifest.json"), mix / "beam_static_fine_mesh_manifest.json")

    mf["runs"][0]["path"] = str(mix / "beam_static_fine.dat")
    mf["runs"][0]["meshManifestPath"] = str(mix / "beam_static_fine_mesh_manifest.json")
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("cadHashMatch=false" in ob for ob in rep["open_obligations"]), rep["open_obligations"]


def test_rt15_p0_3_truncated_dat_collapses_stress_coverage(tmp_path):
    """P0-3 (Astra exploit): truncating beam_static_fine.dat to 1 stress line MUST collapse coverage to 0 -> NO-GO!"""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    orig_dat = Path(mf["runs"][0]["path"])
    trunc_dir = tmp_path / "trunc"
    trunc_dir.mkdir()
    for ext in (".inp", ".sta", ".log"):
        shutil.copy2(orig_dat.with_suffix(ext), trunc_dir / f"beam_static_fine{ext}")

    # Keep RF + U + ONLY 1 stress data row
    kept = []
    seen_stress_hdr = False
    stress_rows = 0
    for ln in orig_dat.read_text(encoding="utf-8").splitlines(keepends=True):
        if "stresses (elem," in ln.lower():
            seen_stress_hdr = True
            kept.append(ln)
            continue
        if seen_stress_hdr:
            if ln.strip():
                stress_rows += 1
                kept.append(ln)
                if stress_rows >= 1:
                    break
            else:
                kept.append(ln)
        else:
            kept.append(ln)
    tdat = trunc_dir / "beam_static_fine.dat"
    tdat.write_text("".join(kept), encoding="utf-8")

    # Even if attacker forges mesh_manifest to match truncated .dat, actual .dat coverage collapses to 0‰!
    mm = json.loads(Path(mf["runs"][0]["meshManifestPath"]).read_text(encoding="utf-8"))
    mm["dat_sha256"] = _sha256(tdat)
    tmm = trunc_dir / "mm.json"
    tmm.write_text(json.dumps(mm), encoding="utf-8")
    mf["runs"][0]["path"] = str(tdat)
    mf["runs"][0]["meshManifestPath"] = str(tmm)
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")

    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert rep["extraction"]["runs"][0]["metrics"]["stress_elset_coverage_permille"] == 0
    assert any("R7_stress_elset_coverage" in ob for ob in rep["open_obligations"])


def test_rt16_p0_4_no_100_collision_truncation_and_tampered_cache_rejected(tmp_path):
    """P0-4 (Astra exploit): 16 overlapping cubes produce 120 collisions — ALL 120 MUST be returned (no [:100]!),
    and tampering with the STEP cache file MUST be detected and recomputed."""
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    assert freecad
    step_16 = tmp_path / "cubes16.step"
    sp = tmp_path / "make16.py"
    sp.write_text(
        f"import FreeCAD, Import, Part\n"
        f"doc = FreeCAD.newDocument('c16')\nobjs = []\n"
        f"for i in range(16):\n"
        f"    o = doc.addObject('Part::Feature', f'Cube_{{i:02d}}')\n"
        f"    o.Label = f'Cube_{{i:02d}}'\n"
        f"    o.Shape = Part.makeBox(10.0, 10.0, 10.0, FreeCAD.Vector(i * 0.1, 0, 0))\n"
        f"    objs.append(o)\n"
        f"doc.recompute()\nImport.export(objs, {str(step_16)!r})\n",
        encoding="utf-8",
    )
    proc = subprocess.run([freecad, str(sp)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and step_16.is_file()

    cdir = tmp_path / "cache"
    ev = extract_step_evidence(step_16, cache_dir=cdir)
    assert ev["static_collisions"] == 120
    assert len(ev["collisions"]) == 120  # ZERO truncation!

    # Tamper cache by wiping `collisions` while keeping `static_collisions` & `sha256`
    cfile = next(cdir.glob("step_*.json"))
    tampered = json.loads(cfile.read_text(encoding="utf-8"))
    tampered["collisions"] = []
    cfile.write_text(json.dumps(tampered), encoding="utf-8")

    ev2 = extract_step_evidence(step_16, cache_dir=cdir)
    assert ev2["cached"] is False
    assert len(ev2["collisions"]) == 120


def test_rt17_p0_5_gci_missing_med_log_and_unit_mismatch_blocked(tmp_path):
    """P0-5 (Astra exploit): broken medium GCI run OR mismatched GCI unitSystem MUST return NO-GO."""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    # 1. Mismatch GCI unitSystem to SI_m_kg_s while target run is MM_N_tonne_s
    mf1 = copy.deepcopy(mf)
    mf1["gciStudies"][0]["unitSystem"] = "SI_m_kg_s"
    m_p.write_text(json.dumps(mf1), encoding="utf-8")
    r1 = audit_project(c_p, m_p)
    assert r1["verdict"] == "NO-GO"
    assert any("unitsMatch=false" in ob for ob in r1["open_obligations"]), r1["open_obligations"]

    # 2. Missing medium .log file
    orig_med = Path(mf["gciStudies"][0]["medPath"])
    mdir = tmp_path / "med_nolog"
    mdir.mkdir()
    for ext in (".dat", ".inp", ".sta"):
        shutil.copy2(orig_med.with_suffix(ext), mdir / f"med{ext}")
    mf2 = copy.deepcopy(mf)
    mf2["gciStudies"][0]["medPath"] = str(mdir / "med.dat")
    m_p.write_text(json.dumps(mf2), encoding="utf-8")
    r2 = audit_project(c_p, m_p)
    assert r2["verdict"] == "NO-GO"
    assert any("medOk=false" in ob for ob in r2["open_obligations"]), r2["open_obligations"]


def test_rt18_p0_6_coherent_power_and_frequency_units(tmp_path):
    """P0-6 (Astra bug): 10 W thermal flux and 100 Hz mode MUST yield identical mW / mHz across all 3 unit systems!"""
    # Physical truth: Q = 10 W = 10,000 mW; f1 = 100 Hz = 100,000 mHz
    cases = [
        ("SI_m_kg_s", 10.0, 100.0),          # 10 W, 100 cycles/s
        ("MM_N_tonne_s", 10000.0, 100.0),    # 10,000 N*mm/s (= 10 W), 100 cycles/s
        ("MM_N_kg_ms", 0.01, 0.1),           # 0.01 kN*mm/ms (= 10 W), 0.1 cycles/ms (= 100 Hz)
    ]
    for usys, q_val, f_val in cases:
        sub = tmp_path / usys
        sub.mkdir()
        (sub / "r.inp").write_text("*HEADING\ntest\n*STEP\n*END STEP\n", encoding="utf-8")
        (sub / "r.sta").write_text("STEP INC\n 1 1 1 0 1.0 1.0 1.0\n", encoding="utf-8")
        (sub / "r.log").write_text("Job finished\n", encoding="utf-8")
        (sub / "r.dat").write_text(
            f" total heat generation for set N_SINK and time  0.1000000E+01\n\n  {q_val:.6E}\n\n"
            f"     E I G E N V A L U E   O U T P U T\n\n"
            f" MODE NO    EIGENVALUE     FREQUENCY     FREQUENCY     IMAGINARY\n"
            f"           (RAD/TIME)^2    (RAD/TIME)   (CYCLES/TIME)  (RAD/TIME)\n"
            f"      1   0.3947842E+06  0.6283185E+03  {f_val:.7E}  0.0000000E+00\n",
            encoding="utf-8",
        )
        rec, _ = extract_solver_run(
            {"runId": usys, "mode": "m", "unitSystem": usys, "path": str(sub / "r.dat")},
            base_dir=sub,
        )
        ms = {m["key"]: m["value"] for m in rec["metrics"]}
        assert ms["heat_abs_mW"] == 10000, f"{usys}: {ms}"
        assert ms["mode_1_mHz"] == 100000, f"{usys}: {ms}"


def test_rt19_p0_7_rkd_file_missing_and_hidden_bom_standard_caught(tmp_path):
    """P0-7 (Astra exploit): missing file emits '' (not 'FILE_MISSING'), AND rogue 'ZZ 999' in bom_items[].standard_ref
    MUST be unioned with top-level `cited_standards` so it cannot hide behind a clean top-level list!"""
    dummy_step = tmp_path / "part.step"
    dummy_step.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    ssot_p = tmp_path / "ssot_rogue.json"
    ssot_p.write_text(
        json.dumps(
            {
                "document_header": {"document_id": "X-1", "revision": "Rev 1"},
                "declared_total_mass_kg": 0.1,
                "cited_standards": ["ISO 4762"],  # clean top-level list!
                "source_artifacts": {
                    "cad_step": {"path": "part.step", "sha256": _sha256(dummy_step)},
                    "absent.pdf": {"path": "absent.pdf", "sha256": "FILE_MISSING"},
                },
                "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "PETG"}],
                "bom_items": [
                    {
                        "balloon": "1",
                        "part_number": "P1",
                        "qty": 1,
                        "mass_each_kg": 0.1,
                        "material": "PETG",
                        "standard_ref": "ZZ 999",  # rogue standard hidden in row!
                        "cad_status": "modeled",
                    }
                ],
                "drawing_callouts": [{"balloon": "1", "part_number": "P1", "qty": 1, "material": "PETG"}],
                "schematic_designators": [],
                "bom_designators": [],
            }
        ),
        encoding="utf-8",
    )
    rec, _ = extract_rkd_package({"packageId": "p", "ssotPackagePath": str(ssot_p)}, base_dir=tmp_path)
    assert "ZZ 999" in rec["citedStandards"]
    absent_row = [s for s in rec["sourceDigests"] if s["artifactKey"] == "absent.pdf"][0]
    assert absent_row["actualSha256"] == ""  # NEVER "FILE_MISSING"!


def test_rt21_p1_strict_json_and_charter_sha_lock(tmp_path):
    """P1: duplicate JSON keys, string 'false' booleans, and wrong expected_charter_sha256 MUST fail closed."""
    dup_p = tmp_path / "dup.json"
    dup_p.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON key"):
        load_strict_json(dup_p)

    ch, mf, c_p, m_p = _abs_beam_files(tmp_path)
    # Wrong expected_charter_sha256
    with pytest.raises(ValueError, match="Charter SHA-256 mismatch"):
        audit_project(c_p, m_p, expected_charter_sha256="0" * 64)

    # String "false" for allowMarginal MUST fail closed (never bool("false") == True!)
    ch["requirements"][5]["allowMarginal"] = "false"
    c_p.write_text(json.dumps(ch), encoding="utf-8")
    with pytest.raises(ValueError, match="strict JSON boolean"):
        audit_project(c_p, m_p)


def test_rt11_thin_step_caught_by_live_submodel_mass_parity_even_if_manifest_forged(tmp_path):
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    thin_step = (ROOT / "examples" / "cantilever_beam" / "beam_200x20x8_wrong.step").resolve()
    thin_sha = _sha256(thin_step)
    mf["geometry"]["stepPath"] = str(thin_step)

    for r in mf["runs"]:
        orig_mm = json.loads(Path(r["meshManifestPath"]).read_text(encoding="utf-8"))
        orig_mm["step_sha256"] = thin_sha
        f_mm = tmp_path / f"forged_{r['runId']}_mm.json"
        f_mm.write_text(json.dumps(orig_mm), encoding="utf-8")
        r["meshManifestPath"] = str(f_mm)
    for k, src_k in (("meshManifestPath", "meshManifestPath"), ("medMeshManifestPath", "medMeshManifestPath"), ("coarseMeshManifestPath", "coarseMeshManifestPath")):
        orig_mm = json.loads(Path(mf["gciStudies"][0][src_k]).read_text(encoding="utf-8"))
        orig_mm["step_sha256"] = thin_sha
        f_mm = tmp_path / f"forged_gci_{k}.json"
        f_mm.write_text(json.dumps(orig_mm), encoding="utf-8")
        mf["gciStudies"][0][k] = str(f_mm)

    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("R5_step_mass_parity" in ob for ob in rep["open_obligations"]), rep["open_obligations"]


def test_rt22_p0a_external_check_matrix_blocks_fail_warn_inconclusive(tmp_path):
    """P0-A + Triad 1.0 §3.3: missing / FAIL / WARN / INCONCLUSIVE / DIAGNOSTIC report holds package (NO-GO);
    only PASS or QUALIFIED with valid triad_envelope.v1 bound to current STEP cadHash clears (GO)."""
    ch, mf, c_p, m_p = _abs_beam_files(tmp_path)
    step_sha = _sha256(Path(mf["geometry"]["stepPath"]))

    in_file = tmp_path / "mechdfx_input.json"
    in_file.write_text('{"cad_parts": [], "bom_items": []}\n', encoding="utf-8")
    in_sha = _sha256(in_file)
    rep_file = tmp_path / "mechdfx_report.json"
    prov_file = tmp_path / "mechdfx_prov.json"

    ch["requirements"].append(
        {
            "reqId": "R99_mechdfx_gate",
            "type": "externalCheckPassed",
            "mode": "static_500N",
            "checkId": "mechdfx_ssot",
            "expectedOwner": "mechdfx",
            "expectedScope": "ssot_bom",
            "allowWarn": False,
        }
    )
    c_p.write_text(json.dumps(ch, indent=2), encoding="utf-8")

    mf["externalChecks"] = [
        {
            "checkId": "mechdfx_ssot",
            "reportJsonPath": str(rep_file),
            "inputPath": str(in_file),
            "provenanceManifestPath": str(prov_file),
        }
    ]
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")

    def _write_report(status_str: str) -> None:
        rep_file.write_text(
            json.dumps(
                {
                    "status": status_str,
                    "triad_envelope": {
                        "schema": "triad_envelope.v1",
                        "tool": "mechdfx",
                        "tool_version": "0.5.0",
                        "check_type": "ssot_bom",
                        "revision": "Rev 1",
                        "cad_sha256": step_sha,
                        "input_sha256": in_sha,
                        "modes_checked": ["static_500N"],
                        "checked_items": ["cad_bom_qty", "mass_rollup"],
                        "skipped_checks": [],
                        "open_limitations": [],
                        "status": status_str,
                    },
                }
            ),
            encoding="utf-8",
        )
        prov_file.write_text(
            json.dumps({"step_sha256": step_sha, "input_sha256": in_sha, "report_sha256": _sha256(rep_file)}),
            encoding="utf-8",
        )

    for bad_status in ("FAIL", "WARN", "INCONCLUSIVE", "DIAGNOSTIC"):
        _write_report(bad_status)
        res = audit_project(c_p, m_p)
        assert res["verdict"] == "NO-GO", f"Status {bad_status} bypassed externalCheckPassed!"
        assert any("R99_mechdfx_gate" in ob for ob in res["open_obligations"])

    for good_status in ("PASS", "QUALIFIED"):
        _write_report(good_status)
        res_ok = audit_project(c_p, m_p)
        assert res_ok["verdict"] == "GO", f"{good_status} failed: {res_ok['open_obligations']}"


def test_rt23_p0b_dload_pressure_mismatch_and_signed_reaction_flip(tmp_path):
    """P0-B & P0-E: mutating HX-200 *DLOAD pressure 2.5 -> 1.0 MPa fails applied_pressure_kPa_min >= 2500;
    flipping reaction sign +500 N -> -500 N flips signed reaction_fz_mN."""
    # 1. HX-200 *DLOAD pressure downgrade 2.5 -> 1.0 MPa
    hx_dat = ROOT / "examples" / "hx200_flange" / "raw_ccx" / "hx200_cover_fine.dat"
    sub = tmp_path / "hx_1mpa"
    sub.mkdir()
    for ext in (".dat", ".sta", ".log"):
        shutil.copy2(hx_dat.with_suffix(ext), sub / f"run{ext}")
    inp_1mpa = hx_dat.with_suffix(".inp").read_text(encoding="utf-8").replace("2.500000", "1.000000")
    (sub / "run.inp").write_text(inp_1mpa, encoding="utf-8")
    rec, _ = extract_solver_run(
        {"runId": "hx", "mode": "pressure_2p5MPa", "unitSystem": "MM_N_tonne_s", "path": str(sub / "run.dat")},
        base_dir=sub,
    )
    ms = {m["key"]: m["value"] for m in rec["metrics"]}
    assert ms["applied_pressure_kPa_min"] == 1000
    assert ms["applied_pressure_kPa_max"] == 1000

    # 2. Signed reaction component preserves sign flip (+500 N vs -500 N)
    _, mf, _, _ = _abs_beam_files(tmp_path)
    bdat = Path(mf["runs"][0]["path"])
    sub2 = tmp_path / "flip_rf"
    sub2.mkdir()
    for ext in (".inp", ".sta", ".log"):
        shutil.copy2(bdat.with_suffix(ext), sub2 / f"b{ext}")
    (sub2 / "b.dat").write_text(
        bdat.read_text(encoding="utf-8").replace(" 5.000000E+02", "-5.000000E+02"),
        encoding="utf-8",
    )
    rec_orig, _ = extract_solver_run(
        {"runId": "orig", "mode": "m", "unitSystem": "MM_N_tonne_s", "path": str(bdat)},
        base_dir=bdat.parent,
    )
    rec_flip, _ = extract_solver_run(
        {"runId": "flip", "mode": "m", "unitSystem": "MM_N_tonne_s", "path": str(sub2 / "b.dat")},
        base_dir=sub2,
    )
    m_orig = {m["key"]: m["value"] for m in rec_orig["metrics"]}
    m_flip = {m["key"]: m["value"] for m in rec_flip["metrics"]}
    assert m_orig["reaction_fz_mN"] == -m_flip["reaction_fz_mN"]
    assert abs(m_orig["reaction_fz_mN"]) > 490_000


def test_rt24_p0e_femis_journal_conflict_and_anisotropic_modal_mass(tmp_path):
    """P0-E: MAPDL .out (0 errors) + conflicting .err (*** ERROR ***) MUST fail closed (`runCompleted=False`);
    anisotropic modal effective mass MUST NOT be emitted as `mesh_mass_g`."""
    sub = tmp_path / "mapdl_conflict"
    sub.mkdir()
    out_p = sub / "job.out"
    err_p = sub / "job.err"
    out_p.write_text(
        " | Ansys MAPDL 2026 R1 |\n"
        " NUMBER OF WARNING MESSAGES ENCOUNTERED=          0\n"
        " NUMBER OF ERROR   MESSAGES ENCOUNTERED=          0\n"
        " RUN COMPLETED\n",
        encoding="utf-8",
    )
    err_p.write_text("*** ERROR *** CP = 1.234\n Element 42 is highly distorted.\n", encoding="utf-8")
    rec, prov = extract_solver_run(
        {"runId": "mc", "mode": "m", "unitSystem": "SI_m_kg_s", "path": str(out_p)},
        base_dir=sub,
    )
    assert prov["journalConflict"] is True
    assert rec["runCompleted"] is False
    assert rec["solverErrors"] >= 1

    # Anisotropic modal effective mass (X=10, Y=10, Z=50) MUST NOT populate mesh_mass_g!
    sub2 = tmp_path / "mapdl_aniso"
    sub2.mkdir()
    out2 = sub2 / "modal.out"
    out2.write_text(
        " | Ansys MAPDL 2026 R1 |\n"
        "  ***** PARTICIPATION FACTOR CALCULATION *****  X  DIRECTION\n"
        "  SUM OF EFFECTIVE MASSES =  10.0000\n"
        "  ***** PARTICIPATION FACTOR CALCULATION *****  Y  DIRECTION\n"
        "  SUM OF EFFECTIVE MASSES =  10.0000\n"
        "  ***** PARTICIPATION FACTOR CALCULATION *****  Z  DIRECTION\n"
        "  SUM OF EFFECTIVE MASSES =  50.0000\n"
        " NUMBER OF WARNING MESSAGES ENCOUNTERED=          0\n"
        " NUMBER OF ERROR   MESSAGES ENCOUNTERED=          0\n"
        " RUN COMPLETED\n",
        encoding="utf-8",
    )
    rec2, _ = extract_solver_run(
        {"runId": "ma", "mode": "m", "unitSystem": "SI_m_kg_s", "path": str(out2)},
        base_dir=sub2,
    )
    ms2 = {m["key"]: m["value"] for m in rec2["metrics"]}
    assert "mesh_mass_g" not in ms2


def test_rt25_triad10_rkd_qty_kind_and_designation_conflict(tmp_path):
    """Triad 1.0 §4.1 & §4.2:
    - `designation` vs `doc_id` / `document_id` conflict fails closed.
    - `bulk_consumable` supports fractional (`continuousMilli`) and justified `"AR"` (`asRequired`) end-to-end in Lean 4.
    - `modeled` STILL strictly rejects fractional qty (1.75) and `"AR"`.
    - Unjustified `"AR"` (no uom, no notes, 0 mass) fails in Lean 4!
    """
    dummy_step = tmp_path / "p.step"
    dummy_step.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    step_sha = _sha256(dummy_step)

    # 1. Conflicting designation vs doc_id -> fail closed ValueError
    conflict_pkg = {
        "document_header": {"designation": "DOC-A", "doc_id": "DOC-B", "revision": "Rev 1"},
        "declared_total_mass_kg": 0.1,
        "source_artifacts": {"cad_step": {"path": "p.step", "sha256": step_sha}},
        "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L"}],
        "bom_items": [{"balloon": "1", "part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L", "cad_status": "modeled"}],
        "drawing_callouts": [{"balloon": "1", "part_number": "P1", "qty": 1, "material": "SS304L"}],
        "schematic_designators": [],
        "bom_designators": [],
    }
    p_conf = tmp_path / "conflict.json"
    p_conf.write_text(json.dumps(conflict_pkg), encoding="utf-8")
    with pytest.raises(ValueError, match="Conflicting document identifiers"):
        extract_rkd_package({"packageId": "c", "ssotPackagePath": str(p_conf)}, base_dir=tmp_path)

    # 2. Valid bulk_consumable with fractional 1.75 m + justified "AR" -> extracted cleanly & proved in Lean 4!
    valid_pkg = {
        "document_header": {"designation": "ASM-100", "doc_id": "ASM-100", "revision": "Rev 1"},
        "declared_total_mass_kg": 0.280,  # 0.100 (P1) + 1.75*0.100 (P2=0.175) + 0.005 (P3 AR allowance)
        "source_artifacts": {"cad_step": {"path": "p.step", "sha256": step_sha}},
        "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L"}],
        "bom_items": [
            {"balloon": "1", "part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L", "cad_status": "modeled"},
            {"balloon": "2", "part_number": "P2_TAPE", "qty": 1.75, "uom": "m", "mass_each_kg": 0.1, "material": "Kapton", "cad_status": "bulk_consumable"},
            {"balloon": "3", "part_number": "P3_GLUE", "qty": "AR", "uom": "ml", "notes": "threadlocker", "mass_each_kg": 0.005, "material": "Loctite", "cad_status": "bulk_consumable"},
        ],
        "drawing_callouts": [
            {"balloon": "1", "part_number": "P1", "qty": 1, "material": "SS304L"},
            {"balloon": "2", "part_number": "P2_TAPE", "qty": 1.75, "material": "Kapton"},
            {"balloon": "3", "part_number": "P3_GLUE", "qty": "AR", "material": "Loctite"},
        ],
        "schematic_designators": [],
        "bom_designators": [],
    }
    p_ok = tmp_path / "valid_qtykind.json"
    p_ok.write_text(json.dumps(valid_pkg), encoding="utf-8")
    rec_ok, prov_ok = extract_rkd_package({"packageId": "qk", "ssotPackagePath": str(p_ok)}, base_dir=tmp_path)
    assert prov_ok["document_designation"] == "ASM-100"
    by_pn = {b["partNumber"]: b for b in rec_ok["bomItems"]}
    assert by_pn["P1"]["qtyKind"] == "discrete" and by_pn["P1"]["qty"] == 1
    assert by_pn["P2_TAPE"]["qtyKind"] == "continuousMilli" and by_pn["P2_TAPE"]["qty"] == 1750
    assert by_pn["P3_GLUE"]["qtyKind"] == "asRequired" and by_pn["P3_GLUE"]["arJustification"] != ""

    # Verify in Lean 4 kernel directly!
    from engcert.pipeline import verify_package
    ch_rkd = {
        "projectName": "RKD_QtyKind_Test",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "rkd", "kind": "rkd"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [
            {"reqId": "R_RKD", "type": "rkdPackage", "mode": "rkd", "packageId": "qk",
             "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": False, "allowedStandards": []}}
        ],
    }
    ev_rkd = {
        "revision": "Rev 1",
        "cad": {"cadHash": step_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
        "runs": [], "gci": [], "rkdPackages": [rec_ok], "artifacts": [], "externalChecks": [], "workingClearances": [],
    }
    rep_ok = verify_package(ch_rkd, ev_rkd)
    assert rep_ok["verdict"] == "GO" and rep_ok["outcome"] == "PROVED", rep_ok

    # 3. Unjustified "AR" (no uom, no notes, 0 mass) MUST fail in Lean 4!
    unjust_pkg = copy.deepcopy(valid_pkg)
    unjust_pkg["declared_total_mass_kg"] = 0.275
    unjust_pkg["bom_items"][2] = {"balloon": "3", "part_number": "P3_GLUE", "qty": "AR", "mass_each_kg": 0.0, "material": "Loctite", "cad_status": "bulk_consumable"}
    p_unjust = tmp_path / "unjust_ar.json"
    p_unjust.write_text(json.dumps(unjust_pkg), encoding="utf-8")
    rec_unjust, _ = extract_rkd_package({"packageId": "qk", "ssotPackagePath": str(p_unjust)}, base_dir=tmp_path)
    assert rec_unjust["bomItems"][2]["arJustification"] == ""
    ev_rkd["rkdPackages"] = [rec_unjust]
    rep_unjust = verify_package(ch_rkd, ev_rkd)
    assert rep_unjust["verdict"] == "NO-GO" and rep_unjust["outcome"] == "REFUTED"

    # P0-10 regressions:
    # (a) uom=false MUST raise ValueError (never coerced to str(False)="False"!)
    bool_uom_pkg = copy.deepcopy(unjust_pkg)
    bool_uom_pkg["bom_items"][2]["uom"] = False
    p_bu = tmp_path / "bool_uom.json"
    p_bu.write_text(json.dumps(bool_uom_pkg), encoding="utf-8")
    with pytest.raises(ValueError, match="Expected string or null"):
        extract_rkd_package({"packageId": "bu", "ssotPackagePath": str(p_bu)}, base_dir=tmp_path)

    # (b) 10x consumables of qty=0.4, mass=0.000001 kg = 4 mg total vs declared=0 with tol=0 -> MUST BE REFUTED!
    ten_pkg = {
        "document_header": {"designation": "T-10", "revision": "Rev 1"},
        "declared_total_mass_kg": 0.1,  # omits the 4 mg across 10 fractional consumables!
        "source_artifacts": {"cad_step": {"path": "p.step", "sha256": step_sha}},
        "cad_parts": [{"part_number": "P00", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L"}],
        "bom_items": [
            {"balloon": "1", "part_number": "P00", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L", "cad_status": "modeled"},
            *[
                {"balloon": str(i + 2), "part_number": f"P{i+1:02d}_C", "qty": 0.4, "uom": "m", "mass_each_kg": 0.000001, "material": "Tape", "cad_status": "bulk_consumable"}
                for i in range(10)
            ],
        ],
        "drawing_callouts": [
            {"balloon": "1", "part_number": "P00", "qty": 1, "material": "SS304L"},
            *[
                {"balloon": str(i + 2), "part_number": f"P{i+1:02d}_C", "qty": 0.4, "material": "Tape"}
                for i in range(10)
            ],
        ],
        "schematic_designators": [],
        "bom_designators": [],
    }
    p_ten = tmp_path / "ten_frac.json"
    p_ten.write_text(json.dumps(ten_pkg), encoding="utf-8")
    rec_ten, _ = extract_rkd_package({"packageId": "qk", "ssotPackagePath": str(p_ten)}, base_dir=tmp_path)
    ch_zero_tol = copy.deepcopy(ch_rkd)
    ch_zero_tol["requirements"][0]["rkdCharter"]["massRollupTolPermille"] = 0
    ev_ten = copy.deepcopy(ev_rkd)
    ev_ten["rkdPackages"] = [rec_ten]
    rep_ten = verify_package(ch_zero_tol, ev_ten)
    assert rep_ten["verdict"] == "NO-GO" and rep_ten["outcome"] == "REFUTED"

    # (c) Lexically fractional modeled qty=1.00000000000000001 MUST be rejected via Decimal parsing!
    p_lex = tmp_path / "lex_frac.json"
    p_lex.write_text(
        json.dumps(valid_pkg).replace('"qty": 1,', '"qty": 1.00000000000000001,', 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="Non-integer qty"):
        extract_rkd_package({"packageId": "lex", "ssotPackagePath": str(p_lex)}, base_dir=tmp_path)

    # (d) BOM with agent_assumption provenance -> fails closed (embeddedCadStepSha == "") -> REFUTED!
    aa_rkd = copy.deepcopy(valid_pkg)
    aa_rkd["bom_items"][0]["provenance"] = {"material": "agent_assumption"}
    p_aa_rkd = tmp_path / "aa_rkd.json"
    p_aa_rkd.write_text(json.dumps(aa_rkd), encoding="utf-8")
    rec_aa_rkd, _ = extract_rkd_package({"packageId": "qk", "ssotPackagePath": str(p_aa_rkd)}, base_dir=tmp_path)
    assert rec_aa_rkd["embeddedCadStepSha"] == ""
    ev_rkd["rkdPackages"] = [rec_aa_rkd]
    assert verify_package(ch_rkd, ev_rkd)["outcome"] == "REFUTED"

    # 4. `modeled` STILL strictly rejects fractional qty (1.75) and "AR"!
    bad_mod = copy.deepcopy(valid_pkg)
    bad_mod["bom_items"][0]["qty"] = 1.75
    p_bm1 = tmp_path / "bad_mod_frac.json"
    p_bm1.write_text(json.dumps(bad_mod), encoding="utf-8")
    with pytest.raises(ValueError, match="Fractional qty"):
        extract_rkd_package({"packageId": "bm1", "ssotPackagePath": str(p_bm1)}, base_dir=tmp_path)

    bad_mod["bom_items"][0]["qty"] = "AR"
    p_bm2 = tmp_path / "bad_mod_ar.json"
    p_bm2.write_text(json.dumps(bad_mod), encoding="utf-8")
    with pytest.raises(ValueError, match="Qty 'AR' forbidden"):
        extract_rkd_package({"packageId": "bm2", "ssotPackagePath": str(p_bm2)}, base_dir=tmp_path)


def test_rt26_external_check_anti_spoofing_dfm_as_ssot_bom(tmp_path):
    """MANDATORY Triad 1.0 §3.3 regression test:
    1. Passing a green `PASS` `dfm_inspection` report under an `ssot_bom` requirement — even if
       `manifest.json` lies and claims `scope: "ssot_bom"` — MUST return `NO-GO / REFUTED`!
    2. Non-empty `skipped_checks`, `agent_assumption` inside report, status mismatch between
       top-level `status` and `triad_envelope.status`, or missing `triad_envelope.v1` MUST return `REFUTED`!
    """
    ch, mf, c_p, m_p = _abs_beam_files(tmp_path)
    step_sha = _sha256(Path(mf["geometry"]["stepPath"]))
    in_file = tmp_path / "input.json"
    in_file.write_text('{"bom": []}\n', encoding="utf-8")
    in_sha = _sha256(in_file)
    rep_file = tmp_path / "report.json"

    ch["requirements"].append(
        {
            "reqId": "R99_ssot_bom_check",
            "type": "externalCheckPassed",
            "mode": "static_500N",
            "checkId": "mechdfx_ssot",
            "expectedOwner": "mechdfx",
            "expectedScope": "ssot_bom",
            "allowWarn": False,
            "requiredItems": ["cad_bom_qty", "mass_rollup"],
        }
    )
    c_p.write_text(json.dumps(ch, indent=2), encoding="utf-8")

    # Attacker spoofs scope="ssot_bom" in manifest.json while pointing to a PASS dfm_inspection report!
    mf["externalChecks"] = [
        {
            "checkId": "mechdfx_ssot",
            "ownerTool": "mechdfx",
            "toolVersion": "0.5.0",
            "scope": "ssot_bom",
            "reportJsonPath": str(rep_file),
            "inputPath": str(in_file),
        }
    ]
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")

    base_env = {
        "schema": "triad_envelope.v1",
        "tool": "mechdfx",
        "tool_version": "0.5.0",
        "check_type": "ssot_bom",
        "revision": "Rev 1",
        "cad_sha256": step_sha,
        "input_sha256": in_sha,
        "modes_checked": ["static_500N"],
        "checked_items": ["cad_bom_qty", "mass_rollup"],
        "skipped_checks": [],
        "open_limitations": [],
        "status": "PASS",
    }

    # Case 1: Green PASS dfm_inspection spoofed as ssot_bom -> MUST be REFUTED / NO-GO!
    env_dfm = dict(base_env, check_type="dfm_inspection")
    rep_file.write_text(json.dumps({"status": "PASS", "triad_envelope": env_dfm}), encoding="utf-8")
    r1 = audit_project(c_p, m_p)
    assert r1["verdict"] == "NO-GO" and r1["outcome"] == "REFUTED"
    assert any("scope=dfm_inspection/ssot_bom" in ob for ob in r1["open_obligations"]), r1["open_obligations"]

    # Case 2: Non-empty skipped_checks -> MUST be REFUTED / NO-GO!
    env_skip = dict(base_env, skipped_checks=["mass_rollup"])
    rep_file.write_text(json.dumps({"status": "PASS", "triad_envelope": env_skip}), encoding="utf-8")
    r2 = audit_project(c_p, m_p)
    assert r2["verdict"] == "NO-GO" and r2["outcome"] == "REFUTED"

    # Case 3: Unconfirmed agent_assumption inside report payload -> MUST be REFUTED / NO-GO!
    rep_file.write_text(
        json.dumps({"status": "PASS", "provenance": {"bolt_friction": "agent_assumption"}, "triad_envelope": base_env}),
        encoding="utf-8",
    )
    r3 = audit_project(c_p, m_p)
    assert r3["verdict"] == "NO-GO" and r3["outcome"] == "REFUTED"
    assert any("agentAssumption=true" in ob for ob in r3["open_obligations"])

    # Case 4: Top-level status="PASS" contradicts triad_envelope.status="FAIL" -> REFUTED / NO-GO!
    env_mis = dict(base_env, status="FAIL")
    rep_file.write_text(json.dumps({"status": "PASS", "triad_envelope": env_mis}), encoding="utf-8")
    r4 = audit_project(c_p, m_p)
    assert r4["verdict"] == "NO-GO" and r4["outcome"] == "REFUTED"
    assert any("envOk=false" in ob for ob in r4["open_obligations"])

    # Case 5: Missing triad_envelope.v1 completely -> REFUTED / NO-GO (never falls back to manifest!)
    rep_file.write_text(json.dumps({"status": "PASS"}), encoding="utf-8")
    r5 = audit_project(c_p, m_p)
    assert r5["verdict"] == "NO-GO" and r5["outcome"] == "REFUTED"

    # Case 6: Genuine ssot_bom PASS with matching triad_envelope.v1 -> GO / PROVED!
    rep_file.write_text(json.dumps({"status": "PASS", "triad_envelope": base_env}), encoding="utf-8")
    r6 = audit_project(c_p, m_p)
    assert r6["verdict"] == "GO" and r6["outcome"] == "PROVED", r6["open_obligations"]


def test_rt27_fem_quantities_multistep_heat_and_3valued_intervals(tmp_path):
    """Triad 1.0 §5.2 & §8:
    - Consumes standardized `femis.quantity.v1` JSON directly.
    - Multi-step heat flows from (step=1, inc=1) and (step=1, inc=2) are NEVER summed across increments!
    - 3-valued interval check on T <= 70 K: 65±2 -> PROVED, 69±2 -> INDETERMINATE, 74±2 -> REFUTED.
    - `statistical_ci` is NEVER auto-equated to `gci_bound`!
    """
    from engcert.pipeline import verify_package

    cad_sha = hashlib.sha256(b"cryo_step").hexdigest()
    src_sha = hashlib.sha256(b"solver_dat").hexdigest()

    def _make_femis_json(temp_k: float, unc_k: float, unc_kind: str = "gci_bound") -> Path:
        p = tmp_path / f"femis_{temp_k}_{unc_k}_{unc_kind}.json"
        payload = {
            "status": "QUALIFIED",
            "triad_envelope": {
                "schema": "triad_envelope.v1",
                "tool": "femis",
                "tool_version": "1.4.0",
                "check_type": "solver_evidence",
                "revision": "Rev 1",
                "cad_sha256": cad_sha,
                "input_sha256": src_sha,
                "modes_checked": ["cryo_4K_70K"],
                "checked_items": ["heat_flow", "temp_max"],
                "skipped_checks": [],
                "open_limitations": [],
                "status": "QUALIFIED",
            },
            "evidence": {
                "solver": "CalculiX",
                "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                "quantities": [
                    # Step 1, Inc 1: -10 W (must NOT be summed with Inc 2!)
                    {"schema": "femis.quantity.v1", "quantity_id": "heat_flow_SINK", "value": -10.0, "unit": "W", "location": "set:SINK", "mode": "cryo_4K_70K", "step": 1, "increment": 1, "time": 0.5, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha, "provenance": "computed_solver", "status": "QUALIFIED"},
                    # Step 1, Inc 2: -17 W on SINK + +17 W on SRC -> net = 0 W, abs = 17 W!
                    {"schema": "femis.quantity.v1", "quantity_id": "heat_flow_SINK", "value": -17.0, "unit": "W", "location": "set:SINK", "mode": "cryo_4K_70K", "step": 1, "increment": 2, "time": 1.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha, "provenance": "computed_solver", "status": "QUALIFIED"},
                    {"schema": "femis.quantity.v1", "quantity_id": "heat_flow_SRC", "value": 17.0, "unit": "W", "location": "set:SRC", "mode": "cryo_4K_70K", "step": 1, "increment": 2, "time": 1.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha, "provenance": "computed_solver", "status": "QUALIFIED"},
                    {
                        "schema": "femis.quantity.v1",
                        "quantity_id": "temp_max_K",
                        "value": temp_k,
                        "unit": "K",
                        "location": "set:FLANGE_S1",
                        "mode": "cryo_4K_70K",
                        "step": 1,
                        "increment": 2,
                        "time": 1.0,
                        "purpose": "absolute_accuracy",
                        "source_sha256": src_sha,
                        "cad_sha256": cad_sha,
                        "uncertainty": {"kind": unc_kind, "half_width": unc_k, "unit": "K", "coverage_factor": None},
                        "provenance": "computed_solver",
                        "status": "QUALIFIED",
                    },
                ],
                "results": {},
                "model": {},
            },
        }
        p.write_text(json.dumps(payload), encoding="utf-8")
        return p

    charter = {
        "projectName": "Cryo_Interval_Test",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "cryo_4K_70K", "kind": "physics"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [
            {"reqId": "TH_HEAT_NET", "type": "runParity", "mode": "cryo_4K_70K", "runId": "th_run", "metric": "heat_net_mW", "target": 0, "absTol": 10, "relTolPermille": 0},
            {"reqId": "TH_TEMP_70K", "type": "intervalUpperBound", "mode": "cryo_4K_70K", "runId": "th_run", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound", "interval_bound"]},
        ],
    }

    def _run_case(temp_k: float, unc_k: float, unc_kind: str = "gci_bound") -> dict:
        jp = _make_femis_json(temp_k, unc_k, unc_kind)
        rec, prov = extract_solver_run(
            {"runId": "th_run", "mode": "cryo_4K_70K", "unitSystem": "SI-m", "path": str(jp)},
            base_dir=tmp_path,
        )
        assert prov["metrics"]["heat_net_mW"] == 0, "Multi-step heat flows were wrongly summed across increments!"
        assert prov["metrics"]["heat_abs_mW"] == 17000
        ev = {
            "revision": "Rev 1",
            "cad": {"cadHash": cad_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
            "runs": [rec], "gci": [], "rkdPackages": [], "artifacts": [], "externalChecks": [], "workingClearances": [],
        }
        return verify_package(charter, ev)

    # 65 ± 2 K <= 70 K -> PROVED (GO)
    r65 = _run_case(65.0, 2.0)
    assert r65["outcome"] == "PROVED" and r65["verdict"] == "GO" and r65["kernel_verified"] is True
    # Notice: mode has BOTH heat AND temp -> NO THERMAL_MODE_MISSING_TEMP_BOUND warning!
    assert not any(w["code"] == "THERMAL_MODE_MISSING_TEMP_BOUND" for w in r65["completeness_warnings"])

    # 69 ± 2 K <= 70 K -> INDETERMINATE (NO-GO, kernel_verified=True!)
    r69 = _run_case(69.0, 2.0)
    assert r69["outcome"] == "INDETERMINATE" and r69["verdict"] == "NO-GO" and r69["kernel_verified"] is True

    # 74 ± 2 K <= 70 K -> REFUTED (NO-GO, kernel_verified=True!)
    r74 = _run_case(74.0, 2.0)
    assert r74["outcome"] == "REFUTED" and r74["verdict"] == "NO-GO" and r74["kernel_verified"] is True

    # 65 ± 2 K with statistical_ci when Charter requires gci_bound/interval_bound -> REFUTED (never conflated!)
    r_stat = _run_case(65.0, 2.0, unc_kind="statistical_ci")
    assert r_stat["outcome"] == "REFUTED" and r_stat["verdict"] == "NO-GO"


def test_rt28_working_clearance_blocks_negative_penalty_diagnostic_and_wrong_kind(tmp_path):
    """Triad 1.0 §7 anti-gaming: negative thermal penalty, DIAGNOSTIC FEM status, wrong UncertaintyKind,
    and skipped_checks in working_clearance_fem MUST all be REFUTED!"""
    demo = ROOT / "cases" / "working_clearance_demo"
    c_src = demo / "charter.json"
    cad_src = demo / "cad_clearance_ok.json"
    fem_src = demo / "fem_clearance_proved.json"
    step_src = demo / "shield_s1_vessel.step"

    def _run_mut(mut_fem) -> dict:
        fem = json.loads(fem_src.read_text(encoding="utf-8"))
        mut_fem(fem)
        fp = tmp_path / "fem_mut.json"
        fp.write_text(json.dumps(fem), encoding="utf-8")
        mf = {
            "revision": "mut",
            "geometry": {"stepPath": str(step_src)},
            "runs": [], "gciStudies": [], "rkdPackages": [], "artifacts": [], "externalChecks": [],
            "workingClearances": [{"clearanceId": "shield_s1_to_vessel_radial", "cadReportPath": str(cad_src), "femReportPath": str(fp)}],
        }
        mp = tmp_path / "mf_mut.json"
        mp.write_text(json.dumps(mf), encoding="utf-8")
        return audit_project(c_src, mp)

    # 1. Negative dg_thermal_um = -500 trying to inflate clearance
    r1 = _run_mut(lambda f: f.update({"dg_thermal_um": -500}))
    assert r1["outcome"] == "REFUTED" and r1["verdict"] == "NO-GO"

    # 2. DIAGNOSTIC FEM status (cannot qualify a working clearance!)
    r2 = _run_mut(lambda f: (f.update({"status": "DIAGNOSTIC"}), f["triad_envelope"].update({"status": "DIAGNOSTIC"})))
    assert r2["outcome"] == "REFUTED" and r2["verdict"] == "NO-GO"

    # 3. statistical_ci instead of allowed gci_bound / interval_bound
    r3 = _run_mut(lambda f: f.update({"uncertainty_kind": "statistical_ci"}))
    assert r3["outcome"] == "REFUTED" and r3["verdict"] == "NO-GO"

    # 4. Non-empty skipped_checks in triad_envelope
    r4 = _run_mut(lambda f: f["triad_envelope"].update({"skipped_checks": ["mesh_convergence"]}))
    assert r4["outcome"] == "REFUTED" and r4["verdict"] == "NO-GO"

    # P0-4 regressions: bad input_sha256, string skipped_checks, extra agent_assumption
    r5 = _run_mut(lambda f: f["triad_envelope"].update({"input_sha256": "bad"}))
    assert r5["outcome"] == "REFUTED" and r5["verdict"] == "NO-GO"

    r6 = _run_mut(lambda f: f["triad_envelope"].update({"skipped_checks": "dg_mech_um"}))
    assert r6["outcome"] == "REFUTED" and r6["verdict"] == "NO-GO"

    r7 = _run_mut(lambda f: f["provenance"].update({"elastic_modulus": "agent_assumption"}))
    assert r7["outcome"] == "REFUTED" and r7["verdict"] == "NO-GO"


def test_rt29_astra_p0_1_to_p0_7_boundary_exploits_all_blocked(tmp_path):
    """Explicit regression suite for ALL Astra 6.3 P0-1..P0-7 & P1 extractor-boundary exploits."""
    from engcert.pipeline import verify_package

    ch, mf, c_p, m_p = _abs_beam_files(tmp_path)
    step_sha = _sha256(Path(mf["geometry"]["stepPath"]))
    src_sha = hashlib.sha256(b"src_solver").hexdigest()

    # P0-1: Forged FEMis JSON (tool=mechdfx, DIAGNOSTIC/FAIL, agent_assumption, missing diagnostics)
    # on untouched cantilever_beam Charter with --expected-charter-sha256 MUST fail REFUTED!
    forged_modal = tmp_path / "forged_modal.json"
    forged_modal.write_text(
        json.dumps(
            {
                "status": "DIAGNOSTIC",
                "triad_envelope": {
                    "schema": "triad_envelope.v1",
                    "tool": "mechdfx",
                    "tool_version": "0.5.0",
                    "check_type": "dfm_inspection",
                    "revision": "Rev 1",
                    "cad_sha256": step_sha,
                    "input_sha256": src_sha,
                    "modes_checked": ["wrong_mode"],
                    "checked_items": [],
                    "skipped_checks": [],
                    "open_limitations": [],
                    "status": "FAIL",
                },
                "evidence": {
                    "solver": "CalculiX",
                    "quantities": [
                        {"schema": "femis.quantity.v1", "quantity_id": "mode_1_hz", "value": 200.0, "unit": "Hz", "provenance": "agent_assumption", "status": "DIAGNOSTIC"},
                        {"schema": "femis.quantity.v1", "quantity_id": "total_mass", "value": 0.314, "unit": "kg", "provenance": "agent_assumption", "status": "DIAGNOSTIC"},
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    mf_forged = copy.deepcopy(mf)
    mf_forged["runs"][1]["path"] = str(forged_modal)  # keep original meshManifestPath (fails!)
    m_forged = tmp_path / "mf_forged.json"
    m_forged.write_text(json.dumps(mf_forged), encoding="utf-8")
    r_p01 = audit_project(c_p, m_forged, expected_charter_sha256=_sha256(c_p))
    assert r_p01["outcome"] == "REFUTED" and r_p01["verdict"] == "NO-GO"

    # P0-3: Stale interval retention (step 1: 65±2 K, step 2: 90 K without uncertainty -> MUST NOT PROVE <= 70 K!)
    stale_json = tmp_path / "stale_interval.json"
    stale_json.write_text(
        json.dumps(
            {
                "status": "QUALIFIED",
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.4.0",
                    "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": src_sha, "modes_checked": ["cryo"], "checked_items": ["temp"],
                    "skipped_checks": [], "open_limitations": [], "status": "QUALIFIED",
                },
                "evidence": {
                    "solver": "CalculiX",
                    "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                    "quantities": [
                        {"schema": "femis.quantity.v1", "quantity_id": "temp_max_K", "value": 65.0, "unit": "K", "mode": "cryo", "step": 1, "time": 1.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": step_sha, "uncertainty": {"kind": "gci_bound", "half_width": 2.0, "unit": "K"}, "provenance": "computed_solver", "status": "QUALIFIED"},
                        {"schema": "femis.quantity.v1", "quantity_id": "temp_max_K", "value": 90.0, "unit": "K", "mode": "cryo", "step": 2, "time": 2.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": step_sha, "uncertainty": None, "provenance": "computed_solver", "status": "QUALIFIED"},
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    rec_stale, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(stale_json)}, base_dir=tmp_path)
    assert rec_stale["intervals"] == [], "Stale step-1 interval survived step-2 update!"

    # P0-3b: Outward conservative rounding on 68.0004 ± 2 K <= 70 K (real upper=70.0004 -> INDETERMINATE!)
    # and 71.9996 ± 2 K >= 70 K (real lower=69.9996 -> INDETERMINATE!)
    for val_k, req_type in ((68.0004, "intervalUpperBound"), (71.9996, "intervalLowerBound")):
        jp = tmp_path / f"round_{val_k}.json"
        jp.write_text(
            json.dumps(
                {
                    "status": "QUALIFIED",
                    "triad_envelope": {
                        "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.4.0",
                        "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": step_sha,
                        "input_sha256": src_sha, "modes_checked": ["cryo"], "checked_items": ["temp"],
                        "skipped_checks": [], "open_limitations": [], "status": "QUALIFIED",
                    },
                    "evidence": {
                        "solver": "CalculiX",
                        "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                        "quantities": [
                            {"schema": "femis.quantity.v1", "quantity_id": "temp_max_K", "value": val_k, "unit": "K", "mode": "cryo", "step": 1, "time": 1.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": step_sha, "uncertainty": {"kind": "gci_bound", "half_width": 2.0, "unit": "K"}, "provenance": "computed_solver", "status": "QUALIFIED"},
                        ],
                    },
                }
            ),
            encoding="utf-8",
        )
        rec_r, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(jp)}, base_dir=tmp_path)
        ch_r = {
            "projectName": "RoundTest",
            "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
            "requiredModes": [{"name": "cryo", "kind": "physics"}],
            "allowedDetachedParts": [], "allowedCollisions": [],
            "requirements": [{"reqId": "T1", "type": req_type, "mode": "cryo", "runId": "th", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound"]}],
        }
        ev_r = {
            "revision": "r", "cad": {"cadHash": step_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
            "runs": [rec_r], "gci": [], "rkdPackages": [], "artifacts": [], "externalChecks": [], "workingClearances": [],
        }
        assert verify_package(ch_r, ev_r)["outcome"] == "INDETERMINATE"

    # P0-6: Negative buckling mode in quantities[] MUST NOT be overwritten by positive legacy results!
    buck_json = tmp_path / "buck_union.json"
    buck_json.write_text(
        json.dumps(
            {
                "status": "QUALIFIED",
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.4.0",
                    "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": src_sha, "modes_checked": ["buck"], "checked_items": ["buckling"],
                    "skipped_checks": [], "open_limitations": [], "status": "QUALIFIED",
                },
                "evidence": {
                    "solver": "Ansys MAPDL",
                    "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                    "quantities": [
                        {"schema": "femis.quantity.v1", "quantity_id": "buckling_factor_1", "value": -2.0, "unit": "dimensionless", "mode": "buck", "step": 1, "time": 1.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": step_sha, "provenance": "computed_solver", "status": "QUALIFIED"},
                    ],
                    "results": {"buckling_factors": [{"mode": 2, "buckling_factor": 3.0, "line": 10}]},
                },
            }
        ),
        encoding="utf-8",
    )
    rec_b, _ = extract_solver_run({"runId": "b", "mode": "buck", "unitSystem": "SI-m", "path": str(buck_json)}, base_dir=tmp_path)
    mb = {m["key"]: m["value"] for m in rec_b["metrics"]}
    assert mb["has_negative_buckling"] == 1 and mb["min_signed_buckling_sf_milli"] == -2000

    # P0-7: provenanceManifestPath on CalculiX without inp_sha256 MUST fail closed!
    orig_dat = Path(mf["runs"][0]["path"])
    pm_no_inp = tmp_path / "pm_no_inp.json"
    pm_no_inp.write_text(json.dumps({"step_sha256": step_sha, "solver_sha256": _sha256(orig_dat)}), encoding="utf-8")
    rec_p7, _ = extract_solver_run(
        {"runId": "r7", "mode": "static_500N", "unitSystem": "MM_N_tonne_s", "path": str(orig_dat), "provenanceManifestPath": str(pm_no_inp)},
        base_dir=tmp_path,
    )
    assert rec_p7["cadHash"] == ""

    # P1: Incompatible explicit unit `temp_max = 65 W` MUST fail closed (`runCompleted = False`)!
    bad_unit_json = tmp_path / "bad_unit.json"
    bad_unit_json.write_text(
        json.dumps(
            {
                "status": "QUALIFIED",
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.4.0",
                    "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": src_sha, "modes_checked": ["cryo"], "checked_items": ["temp"],
                    "skipped_checks": [], "open_limitations": [], "status": "QUALIFIED",
                },
                "evidence": {
                    "solver": "CalculiX",
                    "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                    "quantities": [
                        {"schema": "femis.quantity.v1", "quantity_id": "temp_max_K", "value": 65.0, "unit": "W", "mode": "cryo", "source_sha256": src_sha, "cad_sha256": step_sha, "provenance": "computed_solver", "status": "QUALIFIED"},
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    rec_bu, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(bad_unit_json)}, base_dir=tmp_path)
    assert rec_bu["runCompleted"] is False and rec_bu["solverErrors"] >= 1

    # P1: reqId="sorryAx" on a genuinely refuted package MUST still return REFUTED (not INDETERMINATE)!
    ch_sorry = {
        "projectName": "SorryIdTest",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "m", "kind": "physics"}],
        "allowedDetachedParts": [], "allowedCollisions": [],
        "requirements": [{"reqId": "sorryAx", "type": "runUpperBound", "mode": "m", "runId": "r1", "metric": "x", "maxVal": 10}],
    }
    ev_sorry = {
        "revision": "s", "cad": {"cadHash": step_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
        "runs": [{"runId": "r1", "mode": "m", "solver": "CalculiX", "unitSystem": "SI_m_kg_s", "bundleSha256": src_sha, "cadHash": step_sha, "runCompleted": True, "solverErrors": 0, "metrics": [{"key": "x", "value": 99}], "intervals": []}],
        "gci": [], "rkdPackages": [], "artifacts": [], "externalChecks": [], "workingClearances": [],
    }
    rep_sorry = verify_package(ch_sorry, ev_sorry)
    assert rep_sorry["outcome"] == "REFUTED" and rep_sorry["kernel_verified"] is True

    # P0-5: Deleting `hasAgentAssumption` or `envelopeStatusOk` from externalCheck in verify MUST raise ValueError!
    ev_strip = copy.deepcopy(ev_sorry)
    ev_strip["externalChecks"] = [{"checkId": "c1", "ownerTool": "mechdfx", "toolVersion": "0.5", "scope": "ssot_bom", "inputSha256": src_sha, "reportSha256": src_sha, "cadHash": step_sha, "status": "pass"}]
    with pytest.raises(ValueError, match="missing mandatory security field"):
        verify_package(ch_sorry, ev_strip)

    # P0-4: Nested provenance={"mass":{"kind":"agent_assumption"}} + wrong-type skipped_checks={"bom":"skipped"} + modes_checked mismatch
    rep_nested = tmp_path / "nested_ext.json"
    in_f = tmp_path / "in.json"
    in_f.write_text("{}\n", encoding="utf-8")
    in_sha_f = _sha256(in_f)
    from engcert.pipeline import _extract_external_check_record
    rep_nested.write_text(
        json.dumps(
            {
                "status": "PASS",
                "provenance": {"mass": {"kind": "agent_assumption"}},
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "mechdfx", "tool_version": "0.5.0",
                    "check_type": "ssot_bom", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": in_sha_f, "modes_checked": ["ambient"],
                    "checked_items": ["bom"], "skipped_checks": {"bom": "skipped"},
                    "open_limitations": [], "status": "PASS",
                },
            }
        ),
        encoding="utf-8",
    )
    ec_rec, _ = _extract_external_check_record(
        {"checkId": "c1", "reportJsonPath": str(rep_nested), "inputPath": str(in_f)}, base_dir=tmp_path
    )
    assert ec_rec["hasAgentAssumption"] is True
    assert ec_rec["envelopeStatusOk"] is False


def test_rt30_astra_pass2_remaining_exploits_all_blocked(tmp_path):
    """Explicit regression suite for ALL Astra 6.3 Pass-2 findings."""
    from engcert.invalidation import compute_invalidation_impact
    from engcert.pipeline import _extract_external_check_record, canonical_evidence_sha256, verify_package
    from engcert.requirements import export_charter_to_triad_requirements, validate_triad_charter_alignment

    step_sha = hashlib.sha256(b"pass2_step").hexdigest()
    src_sha = hashlib.sha256(b"pass2_src").hexdigest()

    # 1. FEMis JSON with empty quantities[] and legacy results/model MUST fail closed!
    legacy_json = tmp_path / "legacy_femis.json"
    legacy_json.write_text(
        json.dumps(
            {
                "status": "QUALIFIED",
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.4.0",
                    "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": src_sha, "modes_checked": ["modal"], "checked_items": ["modes"],
                    "skipped_checks": [], "open_limitations": [], "status": "QUALIFIED",
                },
                "evidence": {
                    "solver": "CalculiX",
                    "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                    "quantities": [],
                    "model": {"total_mass": 0.314},
                    "results": {"modes_hz": [{"freq_hz": 200.0, "status": "DIAGNOSTIC"}]},
                },
            }
        ),
        encoding="utf-8",
    )
    rec_leg, _ = extract_solver_run({"runId": "m", "mode": "modal", "unitSystem": "SI-m", "path": str(legacy_json)}, base_dir=tmp_path)
    assert rec_leg["runCompleted"] is False and rec_leg["metrics"] == []

    # 2. Permuted out-of-order quantities (step=2 before step=1) MUST NOT revive step-1 interval!
    perm_json = tmp_path / "permuted.json"
    perm_json.write_text(
        json.dumps(
            {
                "status": "QUALIFIED",
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.4.0",
                    "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": src_sha, "modes_checked": ["cryo"], "checked_items": ["temp"],
                    "skipped_checks": [], "open_limitations": [], "status": "QUALIFIED",
                },
                "evidence": {
                    "solver": "CalculiX",
                    "diagnostics": {"run_completed": True, "errors": 0, "journal_conflict": False},
                    "quantities": [
                        {"schema": "femis.quantity.v1", "quantity_id": "temp_max_K", "value": 90.0, "unit": "K", "mode": "cryo", "step": 2, "time": 2.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": step_sha, "uncertainty": None, "provenance": "computed_solver", "status": "QUALIFIED"},
                        {"schema": "femis.quantity.v1", "quantity_id": "temp_max_K", "value": 65.0, "unit": "K", "mode": "cryo", "step": 1, "time": 1.0, "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": step_sha, "uncertainty": {"kind": "gci_bound", "half_width": 2.0, "unit": "K"}, "provenance": "computed_solver", "status": "QUALIFIED"},
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    rec_perm, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(perm_json)}, base_dir=tmp_path)
    assert rec_perm["intervals"] == []
    assert {m["key"]: m["value"] for m in rec_perm["metrics"]}["max_temp_mK"] == 90000

    # 3. High-precision 68.000000000000001 ± 2 K <= 70 K -> exact Decimal outward rounding -> INDETERMINATE!
    hp_json = tmp_path / "hp.json"
    hp_json.write_text(
        '{"status":"QUALIFIED","triad_envelope":{"schema":"triad_envelope.v1","tool":"femis","tool_version":"1.4.0",'
        '"check_type":"solver_evidence","revision":"Rev 1","cad_sha256":"' + step_sha + '","input_sha256":"' + src_sha + '",'
        '"modes_checked":["cryo"],"checked_items":["temp"],"skipped_checks":[],"open_limitations":[],"status":"QUALIFIED"},'
        '"evidence":{"solver":"CalculiX","diagnostics":{"run_completed":true,"errors":0,"journal_conflict":false},'
        '"quantities":[{"schema":"femis.quantity.v1","quantity_id":"temp_max_K","value":68.000000000000001,"unit":"K",'
        '"mode":"cryo","step":1,"time":1.0,"purpose":"absolute_accuracy","source_sha256":"' + src_sha + '","cad_sha256":"' + step_sha + '",'
        '"uncertainty":{"kind":"gci_bound","half_width":2.0,"unit":"K"},"provenance":"computed_solver","status":"QUALIFIED"}]}}',
        encoding="utf-8",
    )
    rec_hp, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(hp_json)}, base_dir=tmp_path)
    assert rec_hp["intervals"][0]["nominal"] + rec_hp["intervals"][0]["halfWidth"] > 70000

    # 4. Empty modes_checked=[] AND whitespace skipped_checks=[" "] MUST fail closed!
    in_f = tmp_path / "in2.json"
    in_f.write_text("{}\n", encoding="utf-8")
    in_sha = _sha256(in_f)
    ws_rep = tmp_path / "ws_skip.json"
    ws_rep.write_text(
        json.dumps(
            {
                "status": "PASS",
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "mechdfx", "tool_version": "0.5.0",
                    "check_type": "ssot_bom", "revision": "Rev 1", "cad_sha256": step_sha,
                    "input_sha256": in_sha, "modes_checked": [],
                    "checked_items": ["bom"], "skipped_checks": [" "],
                    "open_limitations": [], "status": "PASS",
                },
            }
        ),
        encoding="utf-8",
    )
    ec_ws, _ = _extract_external_check_record({"checkId": "c_ws", "reportJsonPath": str(ws_rep), "inputPath": str(in_f)}, base_dir=tmp_path)
    assert ec_ws["envelopeStatusOk"] is False

    # 5. VCRM semantic metric mismatch (mass vs workingClearance), exact == vs tolerance, 1000.4 vs 1000, reqId="T]1"
    with pytest.raises(ValueError, match="Semantic mismatch"):
        validate_triad_charter_alignment(
            [{"id": "C1", "mode": "cryo", "criterion": {"metric": "mass_g", "op": ">=", "limit": 1000.0, "unit": "g"}}],
            [{"reqId": "C1", "type": "workingClearance", "mode": "cryo", "clearanceId": "x", "gReqUm": 1000, "allowedUncertaintyKinds": ["gci_bound"]}],
        )
    with pytest.raises(ValueError, match="Semantic mismatch"):
        validate_triad_charter_alignment(
            [{"id": "C2", "mode": "cryo", "criterion": {"metric": "g_work_min_um", "op": ">=", "limit": 1000.4, "unit": "um"}}],
            [{"reqId": "C2", "type": "workingClearance", "mode": "cryo", "clearanceId": "x", "gReqUm": 1000, "allowedUncertaintyKinds": ["gci_bound"]}],
        )
    with pytest.raises(ValueError, match="Semantic mismatch"):
        validate_triad_charter_alignment(
            [{"id": "T1", "mode": "cryo", "criterion": {"metric": "max_temp_mK", "op": "==", "limit": 70.0, "unit": "K"}}],
            [{"reqId": "T1", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "max_temp_mK", "target": 70000, "absTol": 5000, "relTolPermille": 0}],
        )
    exp_bracket = export_charter_to_triad_requirements(
        {"projectName": "Br", "requirements": [{"reqId": "T]1", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "max_temp_mK", "maxVal": 70000}]},
        report={"outcome": "REFUTED", "kernel_verified": True, "open_obligations": ["[REQ/T]1] runUpperBound(r.max_temp_mK <= 70000, mode=m): mode=m, val=some 99000"]},
    )
    assert exp_bracket[0]["analysis_status"] == "REFUTED"

    # 6. Shared-file transitive invalidation in `invalidation.py`
    ch_sf = {
        "projectName": "SharedFile",
        "requirements": [
            {"reqId": "R_RUN", "type": "runUpperBound", "mode": "m", "runId": "r1", "metric": "max_mises_kPa", "maxVal": 100, "dependsOn": ["material:S1"]},
            {"reqId": "R_EXT", "type": "externalCheckPassed", "mode": "m", "checkId": "ext1", "expectedOwner": "femis", "expectedScope": "solver_evidence", "allowWarn": False},
        ],
    }
    mf_sf = {
        "runs": [{"runId": "r1", "path": "fem/shared_femis.json"}],
        "externalChecks": [{"checkId": "ext1", "reportJsonPath": "fem/shared_femis.json"}],
    }
    imp_sf = compute_invalidation_impact(ch_sf, ["material:S1"], manifest=mf_sf)
    assert "ext1" in imp_sf["rerun_checks"]["external_checks"]
    assert "R_EXT" not in imp_sf["unaffected_requirements"]

    # 7. Whitespace arJustification="   " rejected in Lean & non-str arJustification=False raises ValueError!
    ch_ar = {
        "projectName": "ArWhitespace",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "rkd", "kind": "rkd"}],
        "allowedDetachedParts": [], "allowedCollisions": [],
        "requirements": [{"reqId": "R1", "type": "rkdPackage", "mode": "rkd", "packageId": "p1", "rkdCharter": {"massRollupTolPermille": 0, "requireMaterialOnDraws": True, "requireE4Schematic": False, "allowedStandards": []}}],
    }
    ev_ar = {
        "revision": "r",
        "cad": {"cadHash": step_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
        "runs": [], "gci": [], "artifacts": [], "externalChecks": [], "workingClearances": [],
        "rkdPackages": [{
            "packageId": "p1", "packageSha256": src_sha, "embeddedCadStepSha": step_sha, "declaredTotalMassMg": 1000,
            "sourceDigests": [{"artifactKey": "cad_step", "expectedSha256": step_sha, "actualSha256": step_sha}],
            "cadParts": [{"partNumber": "P1", "qty": 1, "massEachMg": 1000, "material": "SS"}],
            "bomItems": [
                {"partNumber": "P1", "balloon": "1", "qty": 1, "qtyKind": "discrete", "arJustification": "", "massEachMg": 1000, "material": "SS", "cadStatus": "modeled"},
                {"partNumber": "P2", "balloon": "2", "qty": 0, "qtyKind": "asRequired", "arJustification": "   ", "massEachMg": 0, "material": "Glue", "cadStatus": "consumable"},
            ],
            "drawingCallouts": [
                {"balloon": "1", "partNumber": "P1", "qty": 1, "qtyKind": "discrete", "material": "SS"},
                {"balloon": "2", "partNumber": "P2", "qty": 0, "qtyKind": "asRequired", "material": "Glue"},
            ],
            "schematicDesigs": [], "bomDesigs": [], "citedStandards": [],
        }],
    }
    assert verify_package(ch_ar, ev_ar)["outcome"] == "REFUTED"
    ev_ar["rkdPackages"][0]["bomItems"][1]["arJustification"] = False
    with pytest.raises(ValueError, match="arJustification must be a string"):
        verify_package(ch_ar, ev_ar)

    # 8. Sub-mg mass_each_kg=0.0000004 raises ValueError (zero silent truncation!) + unknown provenance / DIAGNOSTIC RKD fails closed!
    dummy_s = tmp_path / "d.step"
    dummy_s.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    ds_sha = _sha256(dummy_s)
    submg_p = tmp_path / "submg.json"
    submg_p.write_text(
        json.dumps({
            "document_header": {"designation": "SM-1", "revision": "Rev 1"},
            "declared_total_mass_kg": 0.0,
            "source_artifacts": {"cad_step": {"path": "d.step", "sha256": ds_sha}},
            "cad_parts": [],
            "bom_items": [{"balloon": "1", "part_number": "TINY", "qty": 1000000.5, "mass_each_kg": 0.0000004, "material": "Film", "cad_status": "bulk_consumable"}],
            "drawing_callouts": [{"balloon": "1", "part_number": "TINY", "qty": 1000000.5, "material": "Film"}],
            "schematic_designators": [], "bom_designators": [],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="sub-milligram"):
        extract_rkd_package({"packageId": "sm", "ssotPackagePath": str(submg_p)}, base_dir=tmp_path)

    diag_rkd_p = tmp_path / "diag_rkd.json"
    diag_rkd_p.write_text(
        json.dumps({
            "status": "DIAGNOSTIC",
            "document_header": {"designation": "D-1", "revision": "Rev 1"},
            "declared_total_mass_kg": 0.1,
            "source_artifacts": {"cad_step": {"path": "d.step", "sha256": ds_sha}},
            "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS"}],
            "bom_items": [{"balloon": "1", "part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS", "cad_status": "modeled", "provenance": "unknown"}],
            "drawing_callouts": [{"balloon": "1", "part_number": "P1", "qty": 1, "material": "SS"}],
            "schematic_designators": [], "bom_designators": [],
        }),
        encoding="utf-8",
    )
    rec_dr, prov_dr = extract_rkd_package({"packageId": "dr", "ssotPackagePath": str(diag_rkd_p)}, base_dir=tmp_path)
    assert rec_dr["embeddedCadStepSha"] == "" and prov_dr["bad_package_status"] is True

    # 9. `eng-cert verify --expected-evidence-sha256` blocks tampered evidence!
    ev_file = tmp_path / "ev_pin.json"
    ev_ar["rkdPackages"][0]["bomItems"][1]["arJustification"] = "uom=ml"
    ev_file.write_text(json.dumps(ev_ar), encoding="utf-8")
    ch_file = tmp_path / "ch_pin.json"
    ch_file.write_text(json.dumps(ch_ar), encoding="utf-8")
    good_ev_sha = canonical_evidence_sha256(ev_ar)
    res_good = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "eng-cert"), "verify", "--charter", str(ch_file), "--evidence", str(ev_file), "--expected-evidence-sha256", good_ev_sha, "--json"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert res_good.returncode == 0, res_good.stdout + res_good.stderr
    res_bad_pin = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "eng-cert"), "verify", "--charter", str(ch_file), "--evidence", str(ev_file), "--expected-evidence-sha256", "0" * 64, "--json"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert res_bad_pin.returncode != 0 and "Evidence SHA-256 mismatch" in res_bad_pin.stderr


def test_rt31_astra_final_signoff_e1_to_e7_x1_to_x5_r1_to_r3(tmp_path):
    """Comprehensive regression suite covering ALL 12 P0 (E1-E7, X1-X5) and 3 P1 (R1-R3) from Astra Final Sign-Off."""
    from engcert.fem_extractor import UNIT_SCALES, _extract_qoi_scaled
    from engcert.invalidation import compute_invalidation_impact
    from engcert.pipeline import (
        _extract_external_check_record,
        _validate_working_clearance_envelope,
        verify_package,
    )
    from engcert.requirements import (
        export_charter_to_triad_requirements,
        map_triad_requirement_to_charter_req,
        validate_triad_charter_alignment,
        validate_triad_requirement,
    )

    demo_dir = ROOT / "cases/working_clearance_demo"
    step_p = demo_dir / "shield_s1_vessel.step"
    cad_sha = _sha256(step_p)
    src_sha = "1" * 64

    # --- E1: ssot_bom MUST bind inputSha256 to checked RKD packageSha256; missing inputPath, stale old.json, and multi-RKD ambiguity all REFUTED ---
    old_ssot = tmp_path / "old_ssot.json"
    old_ssot.write_text('{"old": true}\n', encoding="utf-8")
    old_sha = _sha256(old_ssot)
    new_ssot = tmp_path / "new_ssot.json"
    new_ssot.write_text('{"new": true}\n', encoding="utf-8")
    new_sha = _sha256(new_ssot)
    ssot_rep = tmp_path / "ssot_rep.json"
    ssot_rep.write_text(
        json.dumps(
            {
                "status": "PASS",
                "triad_envelope": {
                    "schema": "triad_envelope.v1",
                    "tool": "mechdfx",
                    "tool_version": "0.5.0",
                    "check_type": "ssot_bom",
                    "revision": "Rev 1",
                    "cad_sha256": cad_sha,
                    "input_sha256": old_sha,
                    "modes_checked": [],
                    "checked_items": ["cad_vs_bom"],
                    "skipped_checks": [],
                    "open_limitations": [],
                    "status": "PASS",
                },
            }
        ),
        encoding="utf-8",
    )
    ec_no_in, _ = _extract_external_check_record({"checkId": "s1", "reportJsonPath": str(ssot_rep)}, base_dir=tmp_path)
    assert ec_no_in["envelopeStatusOk"] is False and ec_no_in["inputSha256"] == ""
    ec_old, _ = _extract_external_check_record({"checkId": "s1", "reportJsonPath": str(ssot_rep), "inputPath": str(old_ssot)}, base_dir=tmp_path)
    ch_e1 = {
        "projectName": "E1",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "rkd", "kind": "rkd"}, {"name": "art", "kind": "artifact"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [
            {"reqId": "R_RKD", "type": "rkdPackage", "mode": "rkd", "packageId": "p1", "rkdCharter": {"massRollupTolPermille": 0, "requireMaterialOnDraws": False, "requireE4Schematic": False, "allowedStandards": []}},
            {"reqId": "R_EXT", "type": "externalCheckPassed", "mode": "art", "checkId": "s1", "expectedOwner": "mechdfx", "expectedScope": "ssot_bom", "allowWarn": False, "requiredItems": ["cad_vs_bom"], "allowedSkipped": []},
        ],
    }
    rkd_ok = {
        "packageId": "p1", "packageSha256": new_sha, "embeddedCadStepSha": cad_sha, "revision": "Rev 1",
        "declaredTotalMassMg": 1000,
        "sourceDigests": [{"artifactKey": "cad_step", "expectedSha256": cad_sha, "actualSha256": cad_sha}],
        "cadParts": [{"partNumber": "P1", "qty": 1, "massEachMg": 1000, "material": "SS"}],
        "bomItems": [{"partNumber": "P1", "balloon": "1", "qty": 1, "qtyKind": "discrete", "arJustification": "", "massEachMg": 1000, "material": "SS", "cadStatus": "modeled"}],
        "drawingCallouts": [{"balloon": "1", "partNumber": "P1", "qty": 1, "qtyKind": "discrete", "material": "SS"}],
        "schematicDesigs": [], "bomDesigs": [], "citedStandards": [],
    }
    ev_e1 = {
        "revision": "Rev 1",
        "cad": {"cadHash": cad_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
        "runs": [], "gci": [], "rkdPackages": [rkd_ok], "artifacts": [], "externalChecks": [ec_old], "workingClearances": [],
    }
    assert verify_package(ch_e1, ev_e1)["outcome"] == "REFUTED"
    rkd_same_sha = dict(rkd_ok, packageSha256=old_sha)
    ec_rev_old = dict(ec_old, revision="Rev OLD")
    assert verify_package(ch_e1, dict(ev_e1, rkdPackages=[rkd_same_sha], externalChecks=[ec_rev_old]))["outcome"] == "REFUTED"
    rkd_p2 = dict(rkd_same_sha, packageId="p2")
    assert verify_package(ch_e1, dict(ev_e1, rkdPackages=[rkd_same_sha, rkd_p2], externalChecks=[ec_old]))["outcome"] == "REFUTED"
    assert verify_package(ch_e1, dict(ev_e1, rkdPackages=[rkd_same_sha], externalChecks=[ec_old]))["outcome"] == "PROVED"

    # --- E2 & E3: raw CalculiX mode-2-only, NET port vs global net, duplicate port, missing port, time-key ---
    inp_p = tmp_path / "b.inp"
    inp_p.write_text("*HEADING\nAudit\n", encoding="utf-8")
    (tmp_path / "b.sta").write_text("SUMMARY OF JOB INFORMATION\n", encoding="utf-8")
    (tmp_path / "b.log").write_text(" Job finished\n", encoding="utf-8")

    dat_m2 = tmp_path / "b.dat"
    dat_m2.write_text(
        "     E I G E N V A L U E   O U T P U T\n"
        "      2   0.1579137E+07   0.1256637E+04   0.2000000E+03   0.0000000E+00\n",
        encoding="utf-8",
    )
    mm_p = tmp_path / "mesh.json"
    mm_p.write_text(json.dumps({"inp_sha256": _sha256(inp_p), "dat_sha256": _sha256(dat_m2), "step_sha256": cad_sha}), encoding="utf-8")
    rec_m2, _ = extract_solver_run({"runId": "m2", "mode": "modal", "unitSystem": "SI-m", "path": str(dat_m2), "meshManifestPath": str(mm_p)}, base_dir=tmp_path)
    assert "mode_1_mHz" not in {m["key"] for m in rec_m2["metrics"]}
    femis_scripts = Path(os.environ.get("FEMIS_SCRIPTS_DIR", "/home/vladimir/projects/femis-skill/repo/scripts"))
    if (femis_scripts / "extract_solver.py").is_file():
        if str(femis_scripts) not in sys.path:
            sys.path.insert(0, str(femis_scripts))
        import extract_solver as femis_es  # type: ignore

        ev_m2 = femis_es.extract_solver_evidence(dat_m2, unit_system="SI-m")
        with pytest.raises(ValueError, match="Mode 1"):
            _extract_qoi_scaled(ev_m2, "mode_1_mHz", dat_m2, UNIT_SCALES["SI_m_kg_s"])

        dat_net = tmp_path / "b.dat"
        dat_net.write_text(
            " total heat generation for set A and time 1\n  90.0\n"
            " total heat generation for set NET and time 1\n  -10.0\n",
            encoding="utf-8",
        )
        mm_p.write_text(json.dumps({"inp_sha256": _sha256(inp_p), "dat_sha256": _sha256(dat_net), "step_sha256": cad_sha}), encoding="utf-8")
        rec_net, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(dat_net), "meshManifestPath": str(mm_p)}, base_dir=tmp_path)
        assert {m["key"]: m["value"] for m in rec_net["metrics"]}["heat_net_mW"] == 80000
        ev_net = femis_es.extract_solver_evidence(dat_net, unit_system="SI-m")
        assert _extract_qoi_scaled(ev_net, "heat_net_mW", dat_net, UNIT_SCALES["SI_m_kg_s"])[0] == 80000.0

        for bad_txt in (
            " total heat generation for set A and time 1\n  -9.0\n total heat generation for set A and time 1\n  -8.0\n",
            " total heat generation for set A and time 1\n  -9.0\n total heat generation for set B and time 2\n  -8.0\n",
            " total heat generation for set A and time 1.00000000000000001\n  -9.0\n total heat generation for set B and time 1\n  -8.0\n",
        ):
            dat_bad = tmp_path / "b.dat"
            dat_bad.write_text(bad_txt, encoding="utf-8")
            mm_p.write_text(json.dumps({"inp_sha256": _sha256(inp_p), "dat_sha256": _sha256(dat_bad), "step_sha256": cad_sha}), encoding="utf-8")
            rec_b, _ = extract_solver_run({"runId": "th", "mode": "cryo", "unitSystem": "SI-m", "path": str(dat_bad), "meshManifestPath": str(mm_p)}, base_dir=tmp_path)
            assert rec_b["runCompleted"] is False and rec_b["solverErrors"] > 0
            ev_b = femis_es.extract_solver_evidence(dat_bad, unit_system="SI-m")
            with pytest.raises(ValueError):
                _extract_qoi_scaled(ev_b, "heat_net_mW", dat_bad, UNIT_SCALES["SI_m_kg_s"])

    # --- E4, E5, E6: Exact Fraction time & 1e-27 K interval, conflicting duplicates, strict schema/QUALIFIED/source_sha/buckling unit ---
    def _mk_q_json(qs_raw: str, *, checked_items: list[str] | None = None) -> dict:
        jp = tmp_path / "q_probe.json"
        ci = checked_items if checked_items is not None else ["temp_max"]
        jp.write_text(
            '{"status":"PASS","audit":{"overall":"PASS"},"triad_envelope":{"schema":"triad_envelope.v1","tool":"femis",'
            '"tool_version":"1.3.0","check_type":"solver_evidence","revision":"Rev 1","cad_sha256":"' + cad_sha + '",'
            '"input_sha256":"' + src_sha + '","modes_checked":["cryo"],"checked_items":' + json.dumps(ci) + ','
            '"skipped_checks":[],"open_limitations":[],"status":"PASS"},"evidence":{"solver":"CalculiX",'
            '"primary_artifact":{"sha256":"' + src_sha + '"},"diagnostics":{"run_completed":true,"errors":0},'
            '"quantities":' + qs_raw + '}}',
            encoding="utf-8",
        )
        rec, _ = extract_solver_run({"runId": "r", "mode": "cryo", "unitSystem": "SI-m", "path": str(jp)}, base_dir=tmp_path)
        return rec

    q_base = {
        "schema": "femis.quantity.v1", "quantity_id": "temp_max", "value": 65, "unit": "K",
        "step": 1, "increment": 1, "time": 1, "mode": "cryo", "location": "set:F",
        "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha,
        "provenance": "computed_solver", "status": "QUALIFIED",
        "uncertainty": {"kind": "gci_bound", "unit": "K", "half_width": 2},
    }
    rec_e5 = _mk_q_json(json.dumps([dict(q_base, value="VAL")]).replace('"VAL"', "68.000000000000000000000000001"))
    assert rec_e5["runCompleted"] is True
    assert rec_e5["intervals"][0]["nominal"] + rec_e5["intervals"][0]["halfWidth"] == 70001

    rec_e4_order = _mk_q_json(json.dumps([dict(q_base, value=74, time="T2"), q_base]).replace('"T2"', "1.00000000000000001"))
    assert {m["key"]: m["value"] for m in rec_e4_order["metrics"]}["max_temp_mK"] == 74000
    assert _mk_q_json(json.dumps([dict(q_base, value=74), q_base]))["runCompleted"] is False
    for bad_t in ("null", "1e400", '"bad"'):
        assert _mk_q_json(json.dumps([dict(q_base, time="T2")]).replace('"T2"', bad_t))["runCompleted"] is False
    q_h1 = dict(q_base, quantity_id="heat_flow_SINK", location="set:SINK", unit="W", value=-17, time=1)
    q_h2 = dict(q_base, quantity_id="heat_flow_SRC", location="set:SRC", unit="W", value=17, time="T2")
    assert _mk_q_json(json.dumps([q_h1, q_h2]).replace('"T2"', "1.00000000000000001"))["runCompleted"] is False

    assert _mk_q_json(json.dumps([dict(q_base, status="PASS")]))["runCompleted"] is False
    assert _mk_q_json(json.dumps([dict(q_base, source_sha256="2" * 64)]))["runCompleted"] is False
    assert _mk_q_json(json.dumps([{k: v for k, v in q_base.items() if k != "schema"}]))["runCompleted"] is False
    assert _mk_q_json(json.dumps([q_base]), checked_items=[])["runCompleted"] is False
    assert _mk_q_json(json.dumps([dict(q_base, quantity_id="buckling_factor_1", unit="K", value=20)]))["runCompleted"] is False

    # --- E7: Unicode whitespace U+00A0 & U+2003 in arJustification -> REFUTED ---
    for uni_ws in ("\u00a0", "\u2003", "\ufeff"):
        ev_u = copy.deepcopy(ev_e1)
        ev_u["externalChecks"] = []
        ev_u["rkdPackages"][0]["bomItems"].append(
            {"partNumber": "P2", "balloon": "2", "qty": 0, "qtyKind": "asRequired", "arJustification": uni_ws, "massEachMg": 0, "material": "G", "cadStatus": "consumable"}
        )
        ev_u["rkdPackages"][0]["drawingCallouts"].append(
            {"balloon": "2", "partNumber": "P2", "qty": 0, "qtyKind": "asRequired", "material": "G"}
        )
        ch_u = dict(ch_e1, requiredModes=[{"name": "rkd", "kind": "rkd"}], requirements=[ch_e1["requirements"][0]])
        assert verify_package(ch_u, ev_u)["outcome"] == "REFUTED"

    # --- X1 & R1: working_clearance_fem 7 checks, tool_version, open_limitations blocker, u_num_um=0 for gci_bound, revision mismatch ---
    fem_ok = json.loads((demo_dir / "fem_clearance_proved.json").read_text(encoding="utf-8"))
    for bad_fem in (
        dict(fem_ok, u_num_um=0),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], checked_items=[])),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], tool_version=None)),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], open_limitations=["load_drift blocks QUALIFIED"])),
    ):
        ok_v, _ = _validate_working_clearance_envelope(
            bad_fem, expected_schema="working_clearance_fem.v1", expected_tool="femis",
            expected_check_type="working_clearance_fem", expected_input_sha256=bad_fem["solver_sha256"],
            expected_mode=bad_fem["mode"],
        )
        assert ok_v is False
    ch_wc = json.loads((demo_dir / "charter.json").read_text(encoding="utf-8"))
    fem_rev999 = tmp_path / "fem_rev999.json"
    fem_rev999.write_text(json.dumps(dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], revision="Rev 999"))), encoding="utf-8")
    mf_r1 = tmp_path / "mf_r1.json"
    mf_r1.write_text(
        json.dumps(
            {
                "revision": "Rev 1",
                "geometry": {"stepPath": str(step_p)},
                "workingClearances": [{"clearanceId": "shield_s1_to_vessel_radial", "cadReportPath": str(demo_dir / "cad_clearance_ok.json"), "femReportPath": str(fem_rev999)}],
            }
        ),
        encoding="utf-8",
    )
    assert audit_project(demo_dir / "charter.json", mf_r1)["outcome"] == "REFUTED"

    # --- X2, X3, X4: provenance preservation & blocking, dimensional check + ceil, §9.2 enums + MechDfX round-trip ---
    ch_x2 = copy.deepcopy(ch_wc)
    ch_x2["triadRequirements"][0]["provenance"] = "agent_assumption"
    ch_x2_p = tmp_path / "ch_x2.json"
    ch_x2_p.write_text(json.dumps(ch_x2), encoding="utf-8")
    with pytest.raises(ValueError, match="agent_assumption"):
        audit_project(ch_x2_p, demo_dir / "manifest_proved.json")
    exp_x2 = export_charter_to_triad_requirements(ch_x2, report={"outcome": "PROVED", "kernel_verified": True, "open_obligations": []})
    assert exp_x2[0]["provenance"] == "agent_assumption" and exp_x2[0]["analysis_status"] != "PROVED"

    for bad_u in ("m", "kg"):
        ch_x3 = copy.deepcopy(ch_wc)
        ch_x3["triadRequirements"][0]["criterion"]["unit"] = bad_u
        with pytest.raises(ValueError):
            validate_triad_charter_alignment(
                [validate_triad_requirement(ch_x3["triadRequirements"][0])],
                ch_x3["requirements"],
            )
    t_mm = validate_triad_requirement(dict(ch_wc["triadRequirements"][0], criterion={"metric": "g_work_min_um", "op": ">=", "limit": 1.0001, "unit": "mm"}))
    mapped_mm = map_triad_requirement_to_charter_req(t_mm, binding={"clearanceId": "c1"})
    assert mapped_mm is not None and mapped_mm["gReqUm"] == 1001

    t_x4 = validate_triad_requirement(
        dict(
            ch_wc["triadRequirements"][0],
            verification_method="inspection+analysis",
            analysis_status="NOT_APPLICABLE",
            experimental_status="INCONCLUSIVE",
        )
    )
    assert t_x4["verification_method"] == "inspection+analysis"
    with pytest.raises(ValueError, match="only allowed when criterion.op == 'within'"):
        validate_triad_requirement(
            dict(ch_wc["triadRequirements"][0], criterion={"metric": "g_work_min_um", "op": ">=", "limit": 1000.0, "unit": "um", "abs_tol": 5.0})
        )
    exp_x4 = export_charter_to_triad_requirements(
        {
            "projectName": "X4",
            "requirements": [
                {"reqId": "T", "type": "intervalUpperBound", "mode": "cryo", "runId": "r", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound"]},
                {"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 10, "relTolPermille": 0},
            ],
        }
    )
    assert exp_x4[0]["criterion"] == {"metric": "max_temp_mK", "op": "<=", "limit": 70.0, "unit": "K"}
    assert exp_x4[1]["criterion"] == {"metric": "heat_net_mW", "op": "within", "limit": 0.0, "unit": "mW", "abs_tol": 10.0}
    with pytest.raises(ValueError, match="Unrepresentable"):
        export_charter_to_triad_requirements(
            {"projectName": "Bad", "requirements": [{"reqId": "X", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "mystery_unitless", "maxVal": 5}]}
        )
    mechdfx_scripts = Path(os.environ.get("MECHDFX_SCRIPTS_DIR", "/home/vladimir/projects/mechdfx-skill/scripts"))
    if (mechdfx_scripts / "triad_contract.py").is_file():
        if str(mechdfx_scripts) not in sys.path:
            sys.path.insert(0, str(mechdfx_scripts))
        import triad_contract as mech_tc  # type: ignore

        for item in exp_x4:
            mech_tc.validate_triad_requirement(item)

    # --- X5: exact Fraction ROUND_HALF_UP (1.0005 -> 1001, 0.0005 -> 1, 0.0004 -> ValueError) ---
    dummy_s = tmp_path / "x5.step"
    dummy_s.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    ds_sha = _sha256(dummy_s)
    for qty_v, exp_milli in ((1.0005, 1001), (0.0005, 1)):
        p_x5 = tmp_path / f"x5_{qty_v}.json"
        p_x5.write_text(
            json.dumps({
                "document_header": {"designation": "X5-1", "revision": "Rev 1"},
                "declared_total_mass_kg": qty_v * 0.05,
                "source_artifacts": {"cad_step": {"path": "x5.step", "sha256": ds_sha}},
                "cad_parts": [],
                "bom_items": [{"balloon": "1", "part_number": "MLI", "qty": qty_v, "uom": "m2", "mass_each_kg": 0.05, "material": "Al", "cad_status": "bulk_consumable"}],
                "drawing_callouts": [{"balloon": "1", "part_number": "MLI", "qty": qty_v, "material": "Al"}],
            }),
            encoding="utf-8",
        )
        rec_x5, _ = extract_rkd_package({"packageId": "x5", "ssotPackagePath": str(p_x5)}, base_dir=tmp_path)
        assert rec_x5["bomItems"][0]["qty"] == exp_milli and rec_x5["drawingCallouts"][0]["qty"] == exp_milli
    p_x5_zero = tmp_path / "x5_zero.json"
    p_x5_zero.write_text(
        json.dumps({
            "document_header": {"designation": "X5-0", "revision": "Rev 1"},
            "declared_total_mass_kg": 0.0,
            "source_artifacts": {"cad_step": {"path": "x5.step", "sha256": ds_sha}},
            "cad_parts": [],
            "bom_items": [{"balloon": "1", "part_number": "MLI", "qty": 0.0004, "uom": "m2", "mass_each_kg": 0.05, "material": "Al", "cad_status": "bulk_consumable"}],
            "drawing_callouts": [{"balloon": "1", "part_number": "MLI", "qty": 0.0004, "material": "Al"}],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="rounds to 0 milli"):
        extract_rkd_package({"packageId": "x5z", "ssotPackagePath": str(p_x5_zero)}, base_dir=tmp_path)

    # --- R2: impact resolves relative vs absolute aliases + singleLayerAuditJson + GCI manifests ---
    sh_f = tmp_path / "shared_r2.json"
    sh_f.write_text("{}\n", encoding="utf-8")
    ch_r2 = {
        "requirements": [
            {"reqId": "R_RUN", "type": "runUpperBound", "mode": "m", "runId": "r1", "metric": "max_mises_kPa", "maxVal": 100, "dependsOn": ["material:S1"]},
            {"reqId": "R_EXT", "type": "externalCheckPassed", "mode": "m", "checkId": "ext1", "expectedOwner": "femis", "expectedScope": "solver_evidence", "allowWarn": False},
        ]
    }
    for ext_path, run_prop in ((str(sh_f), "path"), ("shared_r2.json", "singleLayerAuditJson")):
        mf_r2 = {
            "runs": [{"runId": "r1", "path": "a.dat", run_prop: "shared_r2.json"}],
            "externalChecks": [{"checkId": "ext1", "reportJsonPath": ext_path}],
        }
        imp_r2 = compute_invalidation_impact(ch_r2, ["material:S1"], manifest=mf_r2, manifest_dir=tmp_path)
        assert imp_r2["unaffected_requirements"] == []
        assert "ext1" in imp_r2["rerun_checks"]["external_checks"]

    # --- R3: `eng-cert verify` rejects raw unbundled evidence without --expected-evidence-sha256 unless --allow-unpinned-raw ---
    ch_r3_p = tmp_path / "ch_r3.json"
    ev_r3_p = tmp_path / "ev_r3.json"
    ch_r3_p.write_text(json.dumps(ch_e1), encoding="utf-8")
    ev_r3_ok = dict(ev_e1, rkdPackages=[rkd_same_sha], externalChecks=[ec_old])
    ev_r3_p.write_text(json.dumps(ev_r3_ok), encoding="utf-8")
    res_unpinned = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "eng-cert"), "verify", "--charter", str(ch_r3_p), "--evidence", str(ev_r3_p), "--json"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert res_unpinned.returncode != 0 and "expected-evidence-sha256" in res_unpinned.stderr
    res_allow = subprocess.run(
        [sys.executable, str(ROOT / "bin" / "eng-cert"), "verify", "--charter", str(ch_r3_p), "--evidence", str(ev_r3_p), "--allow-unpinned-raw", "--json"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert res_allow.returncode == 0 and json.loads(res_allow.stdout)["outcome"] == "PROVED"


def test_rt32_astra_reaudit_n1_to_n8_n12(tmp_path):
    """Direct regression suite for ALL 9 Astra Re-Audit P0s (N1-N8, N12)."""
    from decimal import Decimal
    from engcert.pipeline import _validate_working_clearance_envelope, load_strict_json
    from engcert.requirements import (
        export_charter_to_triad_requirements,
        map_triad_requirement_to_charter_req,
        validate_triad_charter_alignment,
        validate_triad_requirement,
    )

    demo_dir = ROOT / "cases/working_clearance_demo"
    step_p = demo_dir / "shield_s1_vessel.step"
    cad_sha = _sha256(step_p)
    src_sha = "1" * 64
    ch_wc = json.loads((demo_dir / "charter.json").read_text(encoding="utf-8"))
    tr0 = ch_wc["triadRequirements"][0]
    req0 = ch_wc["requirements"][0]

    # --- N1: requirements[].provenance="agent_assumption" MUST NOT be lost on export when triadRequirements shares same ID ---
    cc0 = dict(
        ch_wc,
        triadRequirements=[dict(tr0, experimental_status="NOT_REQUIRED")],
        requirements=[dict(req0, provenance="agent_assumption")],
    )
    exp_n1 = export_charter_to_triad_requirements(cc0)
    assert exp_n1[0]["provenance"] == "agent_assumption"
    mapped_n1 = map_triad_requirement_to_charter_req(exp_n1[0], binding={"clearanceId": req0["clearanceId"]})
    assert mapped_n1 is not None and mapped_n1["provenance"] == "agent_assumption"
    # Rebuilt charter MUST STILL BE BLOCKED by audit_project!
    cc1_p = tmp_path / "n1_rebuilt.json"
    cc1_p.write_text(json.dumps(dict(ch_wc, triadRequirements=exp_n1, requirements=[mapped_n1])), encoding="utf-8")
    with pytest.raises(ValueError, match="agent_assumption"):
        audit_project(cc1_p, demo_dir / "manifest_proved.json")
    # Conflict between triadRequirements provenance and requirements provenance -> ValueError!
    with pytest.raises(ValueError, match="Conflicting provenance"):
        export_charter_to_triad_requirements(
            dict(ch_wc, triadRequirements=[dict(tr0, provenance="confirmed_engineer")], requirements=[dict(req0, provenance="agent_assumption")])
        )
    # externalCheckPassed & rkdPackage bindings MUST also preserve provenance!
    t_aa = validate_triad_requirement(dict(tr0, provenance="agent_assumption"))
    m_ext = map_triad_requirement_to_charter_req(t_aa, binding={"checkId": "C", "expectedScope": "ssot_bom"})
    m_rkd = map_triad_requirement_to_charter_req(t_aa, binding={"packageId": "P", "rkdCharter": {"foo": "bar"}})
    assert m_ext is not None and m_ext.get("provenance") == "agent_assumption"
    assert m_rkd is not None and m_rkd.get("provenance") == "agent_assumption"

    # --- N2: within tolerance drift (±1 mW vs Charter ±10 mW) MUST fail closed in alignment, mapping, and export ---
    tr_w1 = validate_triad_requirement(
        dict(tr0, id="H", mode="cryo", criterion={"metric": "heat_net_mW", "op": "within", "limit": 0, "unit": "mW", "abs_tol": 1})
    )
    hp_10 = {"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 10, "relTolPermille": 0}
    with pytest.raises(ValueError, match="Semantic mismatch"):
        validate_triad_charter_alignment([tr_w1], [hp_10])
    with pytest.raises(ValueError, match="conflicts with criterion.abs_tol"):
        map_triad_requirement_to_charter_req(tr_w1, binding={"runId": "r", "absTol": 10})
    with pytest.raises(ValueError, match="Semantic mismatch"):
        export_charter_to_triad_requirements({"projectName": "N2", "triadRequirements": [tr_w1], "requirements": [hp_10]})

    # --- N12: degC within tolerance (0 ± 1 °C) MUST map absTol = 1000 mK (NOT 274150 mK!) ---
    tr_degc = validate_triad_requirement(
        dict(tr0, id="T", mode="cryo", criterion={"metric": "max_temp_mK", "op": "within", "limit": 0, "unit": "degC", "abs_tol": 1})
    )
    mapped_degc = map_triad_requirement_to_charter_req(tr_degc, binding={"runId": "r"})
    assert mapped_degc is not None
    assert mapped_degc["target"] == 273150
    assert mapped_degc["absTol"] == 1000
    validate_triad_charter_alignment([tr_degc], [mapped_degc])

    # Helper for N3, N4, N5, N6 live audit probes
    q_base = {
        "schema": "femis.quantity.v1", "quantity_id": "temp_max", "value": 65, "unit": "K",
        "step": 1, "increment": 1, "time": 1, "mode": "cryo", "location": "set:F",
        "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha,
        "provenance": "computed_solver", "status": "QUALIFIED",
        "uncertainty": {"kind": "gci_bound", "unit": "K", "half_width": 2},
    }

    def _audit_qs(qs_raw: str, req_obj: dict) -> dict:
        qp = tmp_path / "q_n.json"
        qp.write_text(
            '{"status":"PASS","audit":{"overall":"PASS"},"triad_envelope":{"schema":"triad_envelope.v1","tool":"femis",'
            '"tool_version":"1.3.0","check_type":"solver_evidence","revision":"Rev 1","cad_sha256":"' + cad_sha + '",'
            '"input_sha256":"' + src_sha + '","modes_checked":["cryo"],"checked_items":["temp_max","heat_flow"],'
            '"skipped_checks":[],"open_limitations":[],"status":"PASS"},"evidence":{"solver":"CalculiX",'
            '"primary_artifact":{"sha256":"' + src_sha + '"},"diagnostics":{"run_completed":true,"errors":0},'
            '"quantities":' + qs_raw + '}}',
            encoding="utf-8",
        )
        cp = tmp_path / "ch_n.json"
        cp.write_text(
            json.dumps(
                {
                    "projectName": "N_Probe",
                    "requiredModes": [{"name": "cryo", "kind": "physics"}],
                    "allowedDetachedParts": [], "allowedCollisions": [],
                    "requirements": [req_obj],
                }
            ),
            encoding="utf-8",
        )
        mp = tmp_path / "mf_n.json"
        mp.write_text(
            json.dumps({"revision": "Rev 1", "geometry": {"stepPath": str(step_p)}, "runs": [{"runId": "r", "mode": "cryo", "unitSystem": "SI-m", "path": str(qp)}]}),
            encoding="utf-8",
        )
        return audit_project(cp, mp)

    # --- N3: Duplicate temp_max=65 with conflicting uncertainties (±2 vs ±10) MUST REFUTE in BOTH orderings! ---
    q_wider = dict(q_base, uncertainty={"kind": "gci_bound", "unit": "K", "half_width": 10})
    req_t70 = {"reqId": "T", "type": "intervalUpperBound", "mode": "cryo", "runId": "r", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound"]}
    assert _audit_qs(json.dumps([q_base, q_wider]), req_t70)["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([q_wider, q_base]), req_t70)["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([q_base, q_base]), req_t70)["outcome"] == "PROVED"  # identical duplicate OK

    # --- N4: Tampered heat_flow_net=0 with ports -17 W + +15 W (-2 W sum) MUST REFUTE! ---
    q_sink = dict(q_base, quantity_id="heat_flow_SINK", location="set:SINK", unit="W", value=-17, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.01})
    q_src = dict(q_base, quantity_id="heat_flow_SRC", location="set:SRC", unit="W", value=15, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.01})
    q_net_bad = dict(q_base, quantity_id="heat_flow_net", location="sets:SINK+SRC", unit="W", value=0, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.01})
    req_h0 = {"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 0, "relTolPermille": 0}
    assert _audit_qs(json.dumps([q_sink, q_src, q_net_bad]), req_h0)["outcome"] == "REFUTED"

    # --- N5: 69.9999 K MUST REFUTE max_temp_mK >= 70000 (while 70 K PROVES)! ---
    req_t_lb = {"reqId": "T", "type": "runLowerBound", "mode": "cryo", "runId": "r", "metric": "max_temp_mK", "minVal": 70000}
    assert _audit_qs(json.dumps([dict(q_base, value="VAL")]).replace('"VAL"', "69.9999"), req_t_lb)["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([dict(q_base, value=70)]), req_t_lb)["outcome"] == "PROVED"

    # --- N6: Buckling 1.9999999999999999999 MUST floor to 1999 and REFUTE >= 2000 (while 2 PROVES)! ---
    q_buck = dict(q_base, quantity_id="buckling_factor_1", location="global:buckling_mode_1", unit="dimensionless", uncertainty={"kind": "gci_bound", "unit": "dimensionless", "half_width": 0.01})
    req_b2 = {"reqId": "B", "type": "runLowerBound", "mode": "cryo", "runId": "r", "metric": "buckling_sf_milli", "minVal": 2000}
    assert _audit_qs(json.dumps([dict(q_buck, value="VAL")]).replace('"VAL"', "1.9999999999999999999"), req_b2)["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([dict(q_buck, value=2)]), req_b2)["outcome"] == "PROVED"

    # --- N7: 1050.0000000000000001 um parsed via load_strict_json preserves exact Decimal -> ceil=1051 & blocks 1050 Charter & lossy export! ---
    raw_n7_tr = json.dumps(dict(tr0, criterion=dict(tr0["criterion"], limit="VAL"), analysis_status="PASS", experimental_status="NOT_REQUIRED")).replace('"VAL"', "1050.0000000000000001")
    n7_ch_p = tmp_path / "ch_n7.json"
    n7_ch_p.write_text(
        json.dumps(dict(ch_wc, requirements=[dict(req0, gReqUm=1050)], triadRequirements=["TEMP"])).replace('"TEMP"', raw_n7_tr),
        encoding="utf-8",
    )
    loaded_n7 = load_strict_json(n7_ch_p)
    assert loaded_n7["triadRequirements"][0]["criterion"]["limit"] == Decimal("1050.0000000000000001")
    v_n7 = validate_triad_requirement(loaded_n7["triadRequirements"][0])
    assert map_triad_requirement_to_charter_req(v_n7, binding={"clearanceId": req0["clearanceId"]})["gReqUm"] == 1051
    with pytest.raises(ValueError, match="Semantic mismatch"):
        audit_project(n7_ch_p, demo_dir / "manifest_proved.json")
    with pytest.raises(ValueError, match="Precision loss"):
        export_charter_to_triad_requirements(dict(loaded_n7, requirements=[dict(req0, gReqUm=1050)], triadRequirements=[dict(v_n7, id="OTHER")]))

    # --- N8: working_clearance_fem strict 7 unique untrimmed checks, non-null cad_sha256 & revision, zero top-level blockers ---
    fem_ok = json.loads((demo_dir / "fem_clearance_proved.json").read_text(encoding="utf-8"))
    items = fem_ok["triad_envelope"]["checked_items"]
    for bad_fem in (
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], checked_items=items + ["other"])),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], checked_items=items + items[:1])),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], checked_items=[" " + x + " " for x in items])),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], cad_sha256=None)),
        dict(fem_ok, triad_envelope=dict(fem_ok["triad_envelope"], revision=None)),
        dict(fem_ok, open_limitations=["load drift"]),
        dict(fem_ok, load_drift_contaminated=True),
    ):
        ok_n8, _ = _validate_working_clearance_envelope(
            bad_fem,
            expected_schema="working_clearance_fem.v1",
            expected_tool="femis",
            expected_check_type="working_clearance_fem",
            expected_input_sha256=bad_fem["solver_sha256"],
            expected_mode=bad_fem["mode"],
        )
        assert ok_n8 is False
    ok_good, st_good = _validate_working_clearance_envelope(
        fem_ok,
        expected_schema="working_clearance_fem.v1",
        expected_tool="femis",
        expected_check_type="working_clearance_fem",
        expected_input_sha256=fem_ok["solver_sha256"],
        expected_mode=fem_ok["mode"],
    )
    assert ok_good is True and st_good == "QUALIFIED"


def test_rt33_astra_round3_s1_to_s5(tmp_path):
    """Direct regression suite for ALL 5 Astra Round-3 P0s (S1-S5) + positive controls."""
    from engcert.requirements import (
        export_charter_to_triad_requirements,
        map_triad_requirement_to_charter_req,
        validate_triad_charter_alignment,
        validate_triad_requirement,
    )

    demo_dir = ROOT / "cases/working_clearance_demo"
    step_p = demo_dir / "shield_s1_vessel.step"
    cad_sha = _sha256(step_p)
    src_sha = "1" * 64
    ch_wc = json.loads((demo_dir / "charter.json").read_text(encoding="utf-8"))
    tr0 = ch_wc["triadRequirements"][0]

    q_base = {
        "schema": "femis.quantity.v1", "quantity_id": "temp_max", "value": 69, "unit": "K",
        "step": 1, "increment": 1, "time": 1, "mode": "cryo", "location": "set:F",
        "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha,
        "provenance": "computed_solver", "status": "QUALIFIED",
        "uncertainty": {"kind": "gci_bound", "unit": "K", "half_width": 0.00001},
    }

    def _audit_qs(qs_raw: str, req_obj: dict, *, checked: list[str]) -> dict:
        qp = tmp_path / "q_s.json"
        qp.write_text(
            '{"status":"PASS","audit":{"overall":"PASS"},"triad_envelope":{"schema":"triad_envelope.v1","tool":"femis",'
            '"tool_version":"1.3.0","check_type":"solver_evidence","revision":"Rev 1","cad_sha256":"' + cad_sha + '",'
            '"input_sha256":"' + src_sha + '","modes_checked":["cryo"],"checked_items":' + json.dumps(checked) + ','
            '"skipped_checks":[],"open_limitations":[],"status":"PASS"},"evidence":{"solver":"CalculiX",'
            '"primary_artifact":{"sha256":"' + src_sha + '"},"diagnostics":{"run_completed":true,"errors":0},'
            '"quantities":' + qs_raw + '}}',
            encoding="utf-8",
        )
        cp = tmp_path / "ch_s.json"
        cp.write_text(
            json.dumps(
                {
                    "projectName": "S_Probe",
                    "requiredModes": [{"name": "cryo", "kind": "physics"}],
                    "allowedDetachedParts": [], "allowedCollisions": [],
                    "requirements": [req_obj],
                }
            ),
            encoding="utf-8",
        )
        mp = tmp_path / "mf_s.json"
        mp.write_text(
            json.dumps({"revision": "Rev 1", "geometry": {"stepPath": str(step_p)}, "runs": [{"runId": "r", "mode": "cryo", "unitSystem": "SI-m", "path": str(qp)}]}),
            encoding="utf-8",
        )
        return audit_project(cp, mp)

    # --- S1: runParity with non-zero tolerance rejects 1.4 mW vs 0±1 mW and 68.9999 K vs 70±1 K ---
    req_h1 = {"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 1, "relTolPermille": 0}
    q_s_sink = dict(q_base, quantity_id="heat_flow_SINK", location="set:SINK", unit="W", value=-17.0, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.00001})
    q_s_src_14 = dict(q_base, quantity_id="heat_flow_SRC", location="set:SRC", unit="W", value=17.0014, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.00001})
    q_s_net_14 = dict(q_base, quantity_id="heat_flow_net", location="sets:SINK+SRC", unit="W", value=0.0014, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.00001})
    q_s_src_09 = dict(q_base, quantity_id="heat_flow_SRC", location="set:SRC", unit="W", value=17.0009, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.00001})
    q_s_net_09 = dict(q_base, quantity_id="heat_flow_net", location="sets:SINK+SRC", unit="W", value=0.0009, uncertainty={"kind": "gci_bound", "unit": "W", "half_width": 0.00001})
    assert _audit_qs(json.dumps([q_s_sink, q_s_src_14, q_s_net_14]), req_h1, checked=["heat_flow"])["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([q_s_sink, q_s_src_09, q_s_net_09]), req_h1, checked=["heat_flow"])["outcome"] == "PROVED"

    req_t1k = {"reqId": "T", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "max_temp_mK", "target": 70000, "absTol": 1000, "relTolPermille": 0}
    assert _audit_qs(json.dumps([dict(q_base, value="VAL")]).replace('"VAL"', "68.9999"), req_t1k, checked=["temp_max"])["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([dict(q_base, value=69)]), req_t1k, checked=["temp_max"])["outcome"] == "PROVED"

    # --- S2: heat_flow_net with `sets:SINK+SRC` rejects BOTH missing all ports (`none`) AND extra undeclared port (`Z`) ---
    req_h0 = {"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 0, "relTolPermille": 0}
    req_hm2 = {"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": -2000, "absTol": 0, "relTolPermille": 0}
    q_p_src = dict(q_s_sink, quantity_id="heat_flow_SRC", location="set:SRC", value=15.0)
    q_p_net_ok = dict(q_s_sink, quantity_id="heat_flow_net", location="sets:SINK+SRC", value=-2.0)
    q_p_net_0 = dict(q_s_sink, quantity_id="heat_flow_net", location="sets:SINK+SRC", value=0.0)
    q_p_extra = dict(q_s_sink, quantity_id="heat_flow_Z", location="set:Z", value=2.0)
    assert _audit_qs(json.dumps([q_s_sink, q_p_src, q_p_net_ok]), req_hm2, checked=["heat_flow"])["outcome"] == "PROVED"
    assert _audit_qs(json.dumps([q_p_net_0]), req_h0, checked=["heat_flow"])["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([q_s_sink, q_p_src, q_p_net_0, q_p_extra]), req_h0, checked=["heat_flow"])["outcome"] == "REFUTED"

    # --- S3: Conflicting duplicate reaction_fx_FIXED (20 N vs 5 N) MUST REFUTE in BOTH orderings! ---
    q_fx20 = dict(q_base, quantity_id="reaction_fx_FIXED", location="set:FIXED", unit="N", value=20.0, uncertainty={"kind": "gci_bound", "unit": "N", "half_width": 0.00001})
    q_fx5 = dict(q_fx20, value=5.0)
    req_fx10 = {"reqId": "R", "type": "runUpperBound", "mode": "cryo", "runId": "r", "metric": "reaction_fx_mN", "maxVal": 10000}
    assert _audit_qs(json.dumps([q_fx20]), req_fx10, checked=["reaction_fx"])["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([q_fx20, q_fx5]), req_fx10, checked=["reaction_fx"])["outcome"] == "REFUTED"
    assert _audit_qs(json.dumps([q_fx5, q_fx20]), req_fx10, checked=["reaction_fx"])["outcome"] == "REFUTED"

    # --- S4: artifactBound derives [minVal, maxVal] strictly from criterion; rejects binding absTol=10 vs criterion ±1 ---
    tr_art = validate_triad_requirement(
        dict(tr0, id="A", mode="cryo", owner_tool="engcert", target_object="a", criterion={"metric": "heat_net_mW", "op": "within", "limit": 0, "unit": "mW", "abs_tol": 1})
    )
    mapped_art_ok = map_triad_requirement_to_charter_req(tr_art, binding={"artifactId": "a"})
    assert mapped_art_ok is not None and mapped_art_ok["minVal"] == -1 and mapped_art_ok["maxVal"] == 1
    validate_triad_charter_alignment([tr_art], [mapped_art_ok])
    with pytest.raises(ValueError, match="conflicts with criterion tolerance"):
        map_triad_requirement_to_charter_req(tr_art, binding={"artifactId": "a", "absTol": 10})
    with pytest.raises(ValueError, match="Semantic mismatch"):
        validate_triad_charter_alignment([tr_art], [dict(mapped_art_ok, minVal=-10, maxVal=10)])

    # --- S5: Duplicate requirement IDs within triadRequirements OR requirements rejected BEFORE dict construction! ---
    tr_clean = dict(tr0, experimental_status="NOT_REQUIRED")
    ch_dup = dict(ch_wc, triadRequirements=[dict(tr_clean, provenance="agent_assumption"), tr_clean])
    with pytest.raises(ValueError, match="Duplicate requirement ID"):
        export_charter_to_triad_requirements(ch_dup)
    with pytest.raises(ValueError, match="Duplicate requirement ID"):
        validate_triad_charter_alignment(ch_dup["triadRequirements"], ch_wc["requirements"])
    ch_dup_p = tmp_path / "ch_dup.json"
    ch_dup_p.write_text(json.dumps(ch_dup), encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate requirement ID"):
        audit_project(ch_dup_p, demo_dir / "manifest_proved.json")


def test_rt34_astra_round4_t1_to_t4(tmp_path):
    """Direct regression suite for ALL 4 Astra Round-4 findings (T1-T3 P0, T4 P1) + positive controls."""
    from engcert.requirements import (
        export_charter_to_triad_requirements,
        validate_triad_charter_alignment,
        validate_triad_requirement,
    )

    demo_dir = ROOT / "cases/working_clearance_demo"
    step_p = demo_dir / "shield_s1_vessel.step"
    cad_sha = _sha256(step_p)
    src_sha = "1" * 64
    ch_wc = json.loads((demo_dir / "charter.json").read_text(encoding="utf-8"))
    tr0 = ch_wc["triadRequirements"][0]

    # --- T1: Raw CalculiX duplicate FSUM records on same support FIXED (`reaction_fx_FIXED_1=20` vs `reaction_fx_FIXED_2=5`) -> REFUTED in BOTH orders! ---
    inp_p = tmp_path / "t.inp"
    inp_p.write_text("*HEADING\nT1\n", encoding="utf-8")
    (tmp_path / "t.sta").write_text("SUMMARY OF JOB INFORMATION\n", encoding="utf-8")
    (tmp_path / "t.log").write_text(" Job finished\n", encoding="utf-8")
    ch_fx_p = tmp_path / "ch_t1.json"
    ch_fx_p.write_text(
        json.dumps(
            {
                "projectName": "T1",
                "requiredModes": [{"name": "m", "kind": "physics"}],
                "allowedDetachedParts": [], "allowedCollisions": [],
                "requirements": [{"reqId": "R", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "reaction_fx_mN", "maxVal": 10000}],
            }
        ),
        encoding="utf-8",
    )

    def _run_t1_dat(body: str) -> dict:
        dp = tmp_path / "t.dat"
        dp.write_text(" S T E P       1\n INCREMENT     1\n" + body, encoding="utf-8")
        mm = tmp_path / "t_mesh.json"
        mm.write_text(json.dumps({"inp_sha256": _sha256(inp_p), "dat_sha256": _sha256(dp), "step_sha256": cad_sha}), encoding="utf-8")
        mf = tmp_path / "t_mf.json"
        mf.write_text(
            json.dumps({"revision": "R", "geometry": {"stepPath": str(step_p)}, "runs": [{"runId": "r", "mode": "m", "unitSystem": "SI-m", "path": str(dp), "meshManifestPath": str(mm)}]}),
            encoding="utf-8",
        )
        return audit_project(ch_fx_p, mf)

    assert _run_t1_dat(" total force (fx,fy,fz) for set FIXED and time 1\n  5.0 0.0 0.0\n")["outcome"] == "PROVED"
    assert _run_t1_dat(" total force (fx,fy,fz) for set FIXED and time 1\n  20.0 0.0 0.0\n")["outcome"] == "REFUTED"
    assert _run_t1_dat(
        " total force (fx,fy,fz) for set FIXED and time 1\n  20.0 0.0 0.0\n"
        " total force (fx,fy,fz) for set FIXED and time 1\n  5.0 0.0 0.0\n"
    )["outcome"] == "REFUTED"
    assert _run_t1_dat(
        " total force (fx,fy,fz) for set FIXED and time 1\n  5.0 0.0 0.0\n"
        " total force (fx,fy,fz) for set FIXED and time 1\n  20.0 0.0 0.0\n"
    )["outcome"] == "REFUTED"
    # Distinct supports FIXED=4 + B=5 -> total_net=9 N <= 10 N still PROVED!
    assert _run_t1_dat(
        " total force (fx,fy,fz) for set FIXED and time 1\n  4.0 0.0 0.0\n"
        " total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n"
    )["outcome"] == "PROVED"

    # --- T2: Duplicate heat port via `location="set:SRC"` and `location="SRC"` MUST FAIL CLOSED! ---
    q_h = {
        "schema": "femis.quantity.v1", "quantity_id": "heat_flow_SINK", "value": -17.0, "unit": "W",
        "step": 1, "increment": 1, "time": 1, "mode": "cryo", "location": "set:SINK",
        "purpose": "absolute_accuracy", "source_sha256": src_sha, "cad_sha256": cad_sha,
        "provenance": "computed_solver", "status": "QUALIFIED",
        "uncertainty": {"kind": "gci_bound", "unit": "W", "half_width": 0.00001},
    }
    q_t2 = [
        q_h,
        dict(q_h, quantity_id="heat_flow_SRC", location="set:SRC", value=15.0),
        dict(q_h, quantity_id="heat_flow_SRC", location="SRC", value=2.0),
        dict(q_h, quantity_id="heat_flow_net", location="sets:SINK+SRC", value=0.0),
    ]
    qp_t2 = tmp_path / "q_t2.json"
    qp_t2.write_text(
        json.dumps(
            {
                "status": "PASS", "audit": {"overall": "PASS"},
                "triad_envelope": {
                    "schema": "triad_envelope.v1", "tool": "femis", "tool_version": "1.3.0",
                    "check_type": "solver_evidence", "revision": "Rev 1", "cad_sha256": cad_sha,
                    "input_sha256": src_sha, "modes_checked": ["cryo"], "checked_items": ["heat_flow"],
                    "skipped_checks": [], "open_limitations": [], "status": "PASS",
                },
                "evidence": {"solver": "CalculiX", "primary_artifact": {"sha256": src_sha}, "diagnostics": {"run_completed": True, "errors": 0}, "quantities": q_t2},
            }
        ),
        encoding="utf-8",
    )
    ch_t2_p = tmp_path / "ch_t2.json"
    ch_t2_p.write_text(
        json.dumps(
            {
                "projectName": "T2", "requiredModes": [{"name": "cryo", "kind": "physics"}],
                "allowedDetachedParts": [], "allowedCollisions": [],
                "requirements": [{"reqId": "H", "type": "runParity", "mode": "cryo", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 0, "relTolPermille": 0}],
            }
        ),
        encoding="utf-8",
    )
    mf_t2_p = tmp_path / "mf_t2.json"
    mf_t2_p.write_text(
        json.dumps({"revision": "Rev 1", "geometry": {"stepPath": str(step_p)}, "runs": [{"runId": "r", "mode": "cryo", "unitSystem": "SI-m", "path": str(qp_t2)}]}),
        encoding="utf-8",
    )
    assert audit_project(ch_t2_p, mf_t2_p)["outcome"] == "REFUTED"

    # --- T3: Artifact metric `1.0000000000000001` with ceil (and `1.4` with default round) MUST REFUTE [-1, 1] (while 1.0 PROVES)! ---
    def _audit_art_token(tok: str, rmode: str) -> dict:
        ap = tmp_path / "art_t3.json"
        ap.write_text('{"status":"PASS","cad_sha256":"' + cad_sha + '","q":' + tok + '}', encoding="utf-8")
        cp = tmp_path / "ch_t3.json"
        cp.write_text(
            json.dumps(
                {
                    "projectName": "T3",
                    "requiredModes": [{"name": "m", "kind": "artifact"}],
                    "allowedDetachedParts": [], "allowedCollisions": [],
                    "artifactPolicies": {"a": {"extractMetrics": {"heat_net_mW": {"keys": ["q"], "scale": 1, "round": rmode}}}},
                    "requirements": [{"reqId": "A", "type": "artifactBound", "mode": "m", "artifactId": "a", "metric": "heat_net_mW", "minVal": -1, "maxVal": 1}],
                }
            ),
            encoding="utf-8",
        )
        mp = tmp_path / "mf_t3.json"
        mp.write_text(
            json.dumps({"revision": "R", "geometry": {"stepPath": str(step_p)}, "artifacts": [{"artifactId": "a", "mode": "m", "jsonPath": str(ap), "cadStepShaKeys": ["cad_sha256"]}]}),
            encoding="utf-8",
        )
        return audit_project(cp, mp)

    assert _audit_art_token("1.0000000000000001", "ceil")["outcome"] == "REFUTED"
    assert _audit_art_token("1.4", "round")["outcome"] == "REFUTED"
    assert _audit_art_token("1", "ceil")["outcome"] == "PROVED"
    assert _audit_art_token("0.9", "round")["outcome"] == "PROVED"

    # --- T4: Leading/trailing whitespace in reqId or triadRequirement.id MUST fail closed! ---
    with pytest.raises(ValueError, match="whitespace"):
        validate_triad_requirement(dict(tr0, id=" CLR-001 "))
    ch_t4 = dict(ch_wc, requirements=[dict(ch_wc["requirements"][0], reqId=" CLR-001 ")])
    with pytest.raises(ValueError, match="whitespace"):
        validate_triad_charter_alignment(ch_t4["triadRequirements"], ch_t4["requirements"])
    with pytest.raises(ValueError, match="whitespace"):
        export_charter_to_triad_requirements(ch_t4)
    ch_t4_p = tmp_path / "ch_t4.json"
    ch_t4_p.write_text(json.dumps(ch_t4), encoding="utf-8")
    with pytest.raises(ValueError, match="whitespace"):
        audit_project(ch_t4_p, demo_dir / "manifest_proved.json")


def test_rt35_astra_round5_u1_to_u4(tmp_path: Path) -> None:
    """Astra Round 5 regressions:
    - U1: Multi-support reactions MUST verify support set membership AND exact vector sum / magnitude;
          missing total_net (in either order) or altered total_net MUST REFUTE, while valid 4+5=9 PROVES.
    - U2: Heat-flow port quantity_id MUST agree with canonical location; swapped IDs MUST REFUTE in both orders.
    - U3: JSON boolean true/false MUST be rejected for numeric/scaled artifact metrics (preserving explicit boolean flags like all_pass).
    - U4: Multiple requirements on a single fractional metric (1.4 mW vs A=[-1,1] and B=[2,4]) MUST be order-invariant:
          BOTH A and B MUST export as REFUTED (never PROVED/PASS) in both AB and BA orders on audit AND verify, for both artifactBound and runParity!
    """
    import importlib.util
    from engcert.pipeline import audit_project, sha256_file, verify_package
    from engcert.requirements import export_charter_to_triad_requirements, map_triad_requirement_to_charter_req

    demo_dir = ROOT / "cases" / "working_clearance_demo"
    step_p = demo_dir / "shield_s1_vessel.step"
    cad_sha = sha256_file(step_p)

    femis_es_p = Path(os.environ.get("FEMIS_SCRIPTS_DIR", "/home/vladimir/projects/femis-skill/repo/scripts")) / "extract_solver.py"
    assert femis_es_p.is_file(), f"Missing FEMis extract_solver.py at {femis_es_p}"
    spec_es = importlib.util.spec_from_file_location("femis_extract_solver_u", str(femis_es_p))
    assert spec_es and spec_es.loader
    femis_es = importlib.util.module_from_spec(spec_es)
    spec_es.loader.exec_module(femis_es)

    mechdfx_tc_p = Path(os.environ.get("MECHDFX_SCRIPTS_DIR", "/home/vladimir/projects/mechdfx-skill/scripts")) / "triad_contract.py"
    mechdfx_tc = None
    if mechdfx_tc_p.is_file():
        spec_tc = importlib.util.spec_from_file_location("mechdfx_tc_u", str(mechdfx_tc_p))
        if spec_tc and spec_tc.loader:
            mechdfx_tc = importlib.util.module_from_spec(spec_tc)
            spec_tc.loader.exec_module(mechdfx_tc)

    def _extract_qualified(raw_body: str, tag: str) -> list[dict]:
        sub = tmp_path / f"fem_{tag}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / "l.log").write_text(" Job finished\n", encoding="utf-8")
        dat = sub / "l.dat"
        dat.write_text(" S T E P       1\n INCREMENT     1\n" + raw_body, encoding="utf-8")
        ev = femis_es.extract_solver_evidence(dat, unit_system="SI-m", mode="m", cad_sha256=cad_sha)
        qa = [
            femis_es.qualify_quantity(
                q,
                solver_health_passed=True,
                balance_passed=True,
                load_drift_passed=True,
                fixed_location_verified=True,
                physical_basis_verified=True,
                gci_passed=True,
                uncertainty_kind="gci_bound",
                uncertainty_half_width=0.00001,
            )
            for q in ev["quantities"]
        ]
        assert all(q["status"] == "QUALIFIED" for q in qa)
        return qa

    def _audit_and_verify_qs(
        tag: str,
        qs: list[dict],
        reqs: list[dict],
        *,
        checked: list[str],
        heat_set: str | None = None,
        triad_reqs: list[dict] | None = None,
    ) -> tuple[dict, dict, dict]:
        src_sha = qs[0]["source_sha256"]
        qp = tmp_path / f"q_{tag}.json"
        qp.write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "audit": {"overall": "PASS"},
                    "evidence": {
                        "solver": "CalculiX",
                        "diagnostics": {"run_completed": True, "errors": 0},
                        "quantities": qs,
                        "primary_artifact": {"sha256": src_sha},
                    },
                    "triad_envelope": {
                        "schema": "triad_envelope.v1",
                        "tool": "femis",
                        "tool_version": "1.3.0",
                        "check_type": "solver_evidence",
                        "revision": "Rev 1",
                        "cad_sha256": cad_sha,
                        "input_sha256": src_sha,
                        "modes_checked": ["m"],
                        "checked_items": checked,
                        "skipped_checks": [],
                        "open_limitations": [],
                        "status": "PASS",
                    },
                }
            ),
            encoding="utf-8",
        )
        charter_d: dict = {
            "projectName": f"U_{tag}",
            "requiredModes": [{"name": "m", "kind": "physics"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "requirements": reqs,
        }
        if triad_reqs is not None:
            charter_d["triadRequirements"] = triad_reqs
        cp = tmp_path / f"ch_{tag}.json"
        cp.write_text(json.dumps(charter_d), encoding="utf-8")
        run_spec: dict = {"runId": "r", "mode": "m", "unitSystem": "SI-m", "path": str(qp)}
        if heat_set:
            run_spec["heatSet"] = heat_set
        mp = tmp_path / f"mf_{tag}.json"
        mp.write_text(
            json.dumps({"revision": "Rev 1", "geometry": {"stepPath": str(step_p)}, "runs": [run_spec]}),
            encoding="utf-8",
        )
        ep = tmp_path / f"ev_{tag}.json"
        rep_a = audit_project(cp, mp, out_evidence=ep)
        ev_bundle = json.loads(ep.read_text(encoding="utf-8"))
        rep_v = verify_package(charter_d, ev_bundle["evidence"], charter_sha256=sha256_file(cp))
        assert rep_a["outcome"] == rep_v["outcome"]
        return rep_a, rep_v, charter_d

    # --- U1: Multi-support reactions (20 N + 5 N vs 10 N limit) ---
    raw_u1 = (
        " total force (fx,fy,fz) for set FIXED and time 1\n  20.0 0.0 0.0\n"
        " total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n"
    )
    rf = _extract_qualified(raw_u1, "u1_orig")
    rf_parts = [q for q in rf if not str(q.get("location") or "").startswith("sets:")]
    rf_altered = [
        dict(q, value=5.0) if q["quantity_id"] in ("reaction_fx_total_net", "reaction_mag_total_net") else q
        for q in rf
    ]
    rf_good = _extract_qualified(raw_u1.replace("20.0", "4.0"), "u1_good")
    rreq_u1 = [{"reqId": "R", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "reaction_fx_mN", "maxVal": 10000}]

    assert _audit_and_verify_qs("u1_orig", rf, rreq_u1, checked=["reaction_fx"])[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u1_miss_fwd", rf_parts, rreq_u1, checked=["reaction_fx"])[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u1_miss_rev", list(reversed(rf_parts)), rreq_u1, checked=["reaction_fx"])[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u1_altered", rf_altered, rreq_u1, checked=["reaction_fx"])[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u1_good", rf_good, rreq_u1, checked=["reaction_fx"])[0]["outcome"] == "PROVED"

    # --- U2: Crossed heat-flow quantity_id vs location ---
    raw_u2 = (
        " total heat generation for set SINK and time 1\n  -17.0\n"
        " total heat generation for set SRC and time 1\n  15.0\n"
    )
    hp_u2 = _extract_qualified(raw_u2, "u2_orig")
    q_net = next(q for q in hp_u2 if q["quantity_id"] == "heat_flow_net")
    q_sink = next(q for q in hp_u2 if q["location"] == "set:SINK")
    q_src = next(q for q in hp_u2 if q["location"] == "set:SRC")
    hp_crossed = [q_net, dict(q_sink, quantity_id="heat_flow_SRC"), dict(q_src, quantity_id="heat_flow_SINK")]
    req_u2_16 = [{"reqId": "H", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "heat_set_abs_SINK_mW", "maxVal": 16000}]
    req_u2_17 = [{"reqId": "H", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "heat_set_abs_SINK_mW", "maxVal": 17000}]

    assert _audit_and_verify_qs("u2_orig", hp_u2, req_u2_16, checked=["heat_flow"], heat_set="SINK")[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u2_cross_fwd", hp_crossed, req_u2_16, checked=["heat_flow"], heat_set="SINK")[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u2_cross_rev", list(reversed(hp_crossed)), req_u2_16, checked=["heat_flow"], heat_set="SINK")[0]["outcome"] == "REFUTED"
    assert _audit_and_verify_qs("u2_good", hp_u2, req_u2_17, checked=["heat_flow"], heat_set="SINK")[0]["outcome"] == "PROVED"

    # --- U3: Boolean true/false MUST fail closed on numeric/scaled artifact metrics (while all_pass stays valid) ---
    def _run_u3(tok: str, *, metric_spec: dict | list, metric_name: str = "heat_net_mW", min_v: int = -1, max_v: int = 1) -> dict:
        ap = tmp_path / "art_u3.json"
        ap.write_text('{"status":"PASS","cad_sha256":"' + cad_sha + '","q":' + tok + '}', encoding="utf-8")
        cp = tmp_path / "ch_u3.json"
        cp.write_text(
            json.dumps(
                {
                    "projectName": "U3",
                    "requiredModes": [{"name": "m", "kind": "artifact"}],
                    "allowedDetachedParts": [],
                    "allowedCollisions": [],
                    "artifactPolicies": {"a": {"extractMetrics": {metric_name: metric_spec}}},
                    "requirements": [
                        {"reqId": "A", "type": "artifactBound", "mode": "m", "artifactId": "a", "metric": metric_name, "minVal": min_v, "maxVal": max_v}
                    ],
                }
            ),
            encoding="utf-8",
        )
        mp = tmp_path / "mf_u3.json"
        mp.write_text(
            json.dumps({"revision": "R", "geometry": {"stepPath": str(step_p)}, "artifacts": [{"artifactId": "a", "mode": "m", "jsonPath": str(ap), "cadStepShaKeys": ["cad_sha256"]}]}),
            encoding="utf-8",
        )
        return audit_project(cp, mp)

    scaled_spec = {"keys": ["q"], "scale": 1000, "round": "ceil"}
    for bad_bool in ("true", "false"):
        with pytest.raises(ValueError, match="boolean"):
            _run_u3(bad_bool, metric_spec=scaled_spec)
        with pytest.raises(ValueError, match="boolean"):
            _run_u3(bad_bool, metric_spec=["q"])
    assert _run_u3("1", metric_spec=scaled_spec)["outcome"] == "REFUTED"
    assert _run_u3("0.0010000000000000001", metric_spec=scaled_spec)["outcome"] == "REFUTED"
    assert _run_u3("-0.0010000000000000001", metric_spec=scaled_spec)["outcome"] == "REFUTED"
    assert _run_u3("0.001", metric_spec=scaled_spec)["outcome"] == "PROVED"
    assert _run_u3("-0.001", metric_spec=scaled_spec)["outcome"] == "PROVED"
    # Explicit boolean flag `all_pass` without numeric scale/round MUST still work!
    assert _run_u3("true", metric_spec=["q"], metric_name="all_pass", min_v=1, max_v=1)["outcome"] == "PROVED"
    assert _run_u3("false", metric_spec=["q"], metric_name="all_pass", min_v=1, max_v=1)["outcome"] == "REFUTED"

    # --- U4: Order-invariant REFUTED on BOTH A=[-1,1] and B=[2,4] for 1.4 mW (artifactBound AND runParity, audit AND verify) ---
    tr_a = {
        "schema": "triad_requirement.v1",
        "id": "A",
        "statement": "Heat flow within 1 mW of 0 mW",
        "source_ref": "TZ-U4",
        "mode": "m",
        "load_spec": "steady",
        "target_object": "a",
        "verification_method": "analysis",
        "owner_tool": "engcert",
        "criterion": {"metric": "heat_net_mW", "op": "within", "limit": 0, "unit": "mW", "abs_tol": 1},
        "depends_on": [],
        "analysis_status": "PENDING",
        "experimental_status": "NOT_REQUIRED",
    }
    tr_b = dict(tr_a, id="B", statement="Heat flow within 1 mW of 3 mW", criterion=dict(tr_a["criterion"], limit=3))

    # U4a: artifactBound on 1.4 mW across [A], [B], [A,B], [B,A]
    ap_u4 = tmp_path / "art_u4.json"
    ap_u4.write_text(json.dumps({"status": "PASS", "cad_sha256": cad_sha, "q": 1.4}), encoding="utf-8")
    mp_u4 = tmp_path / "mf_u4.json"
    mp_u4.write_text(
        json.dumps({"revision": "R", "geometry": {"stepPath": str(step_p)}, "artifacts": [{"artifactId": "a", "mode": "m", "jsonPath": str(ap_u4), "cadStepShaKeys": ["cad_sha256"]}]}),
        encoding="utf-8",
    )
    for trs in ([tr_a], [tr_b], [tr_a, tr_b], [tr_b, tr_a]):
        ch_u4 = {
            "projectName": "U4_art",
            "requiredModes": [{"name": "m", "kind": "artifact"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "artifactPolicies": {"a": {"extractMetrics": {"heat_net_mW": {"keys": ["q"], "scale": 1, "round": "ceil"}}}},
            "requirements": [map_triad_requirement_to_charter_req(t, binding={"artifactId": "a"}) for t in trs],
            "triadRequirements": trs,
        }
        cp_u4 = tmp_path / f"ch_u4_art_{'_'.join(t['id'] for t in trs)}.json"
        cp_u4.write_text(json.dumps(ch_u4), encoding="utf-8")
        ep_u4 = tmp_path / f"ev_u4_art_{'_'.join(t['id'] for t in trs)}.json"
        rep_a = audit_project(cp_u4, mp_u4, out_evidence=ep_u4)
        ev_b = json.loads(ep_u4.read_text(encoding="utf-8"))
        rep_v = verify_package(ch_u4, ev_b["evidence"], charter_sha256=sha256_file(cp_u4))
        for rep in (rep_a, rep_v):
            assert rep["outcome"] == "REFUTED"
            rows = export_charter_to_triad_requirements(ch_u4, rep)
            assert [r["analysis_status"] for r in rows] == ["REFUTED"] * len(trs)
            if mechdfx_tc is not None:
                assert mechdfx_tc.validate_triad_requirement_doc({"schema": "triad_vcrm.v1", "requirements": rows})["status"] == "FAIL"
                for row in rows:
                    assert mechdfx_tc.validate_triad_requirement_doc(row)["status"] == "FAIL"

    # U4b: runParity on FEMis -17 W / +17.0014 W (= +1.4 mW) across [A], [B], [A,B], [B,A]
    hp_u4 = _extract_qualified(
        " total heat generation for set SINK and time 1\n  -17.0\n total heat generation for set SRC and time 1\n  17.0014\n",
        "u4_run",
    )
    tr_a_r = dict(tr_a, target_object="r", owner_tool="femis")
    tr_b_r = dict(tr_b, target_object="r", owner_tool="femis")
    for trs in ([tr_a_r], [tr_b_r], [tr_a_r, tr_b_r], [tr_b_r, tr_a_r]):
        reqs_r = [
            {
                "reqId": t["id"],
                "type": "runParity",
                "mode": "m",
                "runId": "r",
                "metric": "heat_net_mW",
                "target": int(t["criterion"]["limit"]),
                "absTol": 1,
                "relTolPermille": 0,
            }
            for t in trs
        ]
        tag = "u4_run_" + "_".join(t["id"] for t in trs)
        rep_a, rep_v, ch_r = _audit_and_verify_qs(tag, hp_u4, reqs_r, checked=["heat_flow"], triad_reqs=trs)
        for rep in (rep_a, rep_v):
            assert rep["outcome"] == "REFUTED"
            rows = export_charter_to_triad_requirements(ch_r, rep)
            assert [r["analysis_status"] for r in rows] == ["REFUTED"] * len(trs)
            if mechdfx_tc is not None:
                assert mechdfx_tc.validate_triad_requirement_doc({"schema": "triad_vcrm.v1", "requirements": rows})["status"] == "FAIL"
                for row in rows:
                    assert mechdfx_tc.validate_triad_requirement_doc(row)["status"] == "FAIL"


def test_rt36_astra_round6_v1_to_v5(tmp_path: Path) -> None:
    """Astra Round 6 regressions:
    - V1: Multi-support reaction sums and vector magnitudes MUST use exact Fraction sums + exact `math.isqrt` norm bounds
          (raw DAT 5.000000000000001+5 -> REFUTED, JSON 5.0000005+5 rounded to 10 -> REFUTED,
          JSON mag 9995.005+5 rounded to 10000 -> REFUTED; exact controls PROVE).
    - V2: Heat balance MUST use exact recomputed `port_sum_mw` bounds (JSON -17+17.0010005 rounded to 0.001 -> REFUTED;
          raw DAT -0.0008+0.0018000000000000001 -> REFUTED; -0.0008+0.0018 -> PROVED).
    - V3: Explicit `type="bool"` on physical/dimensional artifact metrics (`heat_net_mW`) MUST fail closed for any input
          (while explicit boolean flags like `all_pass` stay valid).
    - V4: Single support names ending in `TOTAL_NET` (`FIXED_TOTAL_NET`, `TOTAL_NET`) with `location="set:..."` MUST PROVE.
    - V5: Lean kernel `MetricValue` exact `[value, hiVal]` enclosure evaluates A=[-1,1], B=[2,4], C=[-3,3] on 1.4 mW
          independently: A->REFUTED, B->REFUTED, C->PROVED in ALL orders (C, AC, BC, ABC, CBA) on audit AND verify
          for both `artifactBound` and `runParity`!
    """
    import importlib.util
    from engcert.pipeline import audit_project, sha256_file, verify_package
    from engcert.requirements import export_charter_to_triad_requirements, map_triad_requirement_to_charter_req

    demo_dir = ROOT / "cases" / "working_clearance_demo"
    step_p = demo_dir / "shield_s1_vessel.step"
    cad_sha = sha256_file(step_p)

    femis_es_p = Path(os.environ.get("FEMIS_SCRIPTS_DIR", "/home/vladimir/projects/femis-skill/repo/scripts")) / "extract_solver.py"
    assert femis_es_p.is_file()
    spec_es = importlib.util.spec_from_file_location("femis_extract_solver_v", str(femis_es_p))
    assert spec_es and spec_es.loader
    femis_es = importlib.util.module_from_spec(spec_es)
    spec_es.loader.exec_module(femis_es)

    mechdfx_tc_p = Path(os.environ.get("MECHDFX_SCRIPTS_DIR", "/home/vladimir/projects/mechdfx-skill/scripts")) / "triad_contract.py"
    mechdfx_tc = None
    if mechdfx_tc_p.is_file():
        spec_tc = importlib.util.spec_from_file_location("mechdfx_tc_v", str(mechdfx_tc_p))
        if spec_tc and spec_tc.loader:
            mechdfx_tc = importlib.util.module_from_spec(spec_tc)
            spec_tc.loader.exec_module(mechdfx_tc)

    def _extract_q(raw_body: str, tag: str) -> list[dict]:
        sub = tmp_path / f"vf_{tag}"
        sub.mkdir(parents=True, exist_ok=True)
        (sub / "l.log").write_text(" Job finished\n", encoding="utf-8")
        dat = sub / "l.dat"
        dat.write_text(" S T E P       1\n INCREMENT     1\n" + raw_body, encoding="utf-8")
        ev = femis_es.extract_solver_evidence(dat, unit_system="SI-m", mode="m", cad_sha256=cad_sha)
        qa = [
            femis_es.qualify_quantity(
                q,
                solver_health_passed=True,
                balance_passed=True,
                load_drift_passed=True,
                fixed_location_verified=True,
                physical_basis_verified=True,
                gci_passed=True,
                uncertainty_kind="gci_bound",
                uncertainty_half_width=0.00001,
            )
            for q in ev["quantities"]
        ]
        assert all(q["status"] == "QUALIFIED" for q in qa)
        return qa

    def _audit_verify_json(tag: str, qs: list[dict], reqs: list[dict], *, checked: list[str], triad_reqs: list[dict] | None = None) -> tuple[dict, dict, dict]:
        src_sha = qs[0]["source_sha256"]
        qp = tmp_path / f"vq_{tag}.json"
        qp.write_text(
            json.dumps(
                {
                    "status": "PASS",
                    "audit": {"overall": "PASS"},
                    "evidence": {
                        "solver": "CalculiX",
                        "diagnostics": {"run_completed": True, "errors": 0},
                        "quantities": qs,
                        "primary_artifact": {"sha256": src_sha},
                    },
                    "triad_envelope": {
                        "schema": "triad_envelope.v1",
                        "tool": "femis",
                        "tool_version": "1.3.0",
                        "check_type": "solver_evidence",
                        "revision": "Rev 1",
                        "cad_sha256": cad_sha,
                        "input_sha256": src_sha,
                        "modes_checked": ["m"],
                        "checked_items": checked,
                        "skipped_checks": [],
                        "open_limitations": [],
                        "status": "PASS",
                    },
                }
            ),
            encoding="utf-8",
        )
        ch_d: dict = {
            "projectName": f"V_{tag}",
            "requiredModes": [{"name": "m", "kind": "physics"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "requirements": reqs,
        }
        if triad_reqs is not None:
            ch_d["triadRequirements"] = triad_reqs
        cp = tmp_path / f"vch_{tag}.json"
        cp.write_text(json.dumps(ch_d), encoding="utf-8")
        mp = tmp_path / f"vmf_{tag}.json"
        mp.write_text(
            json.dumps({"revision": "Rev 1", "geometry": {"stepPath": str(step_p)}, "runs": [{"runId": "r", "mode": "m", "unitSystem": "SI-m", "path": str(qp)}]}),
            encoding="utf-8",
        )
        ep = tmp_path / f"vev_{tag}.json"
        rep_a = audit_project(cp, mp, out_evidence=ep)
        ev_b = json.loads(ep.read_text(encoding="utf-8"))
        rep_v = verify_package(ch_d, ev_b["evidence"], charter_sha256=sha256_file(cp))
        assert rep_a["outcome"] == rep_v["outcome"]
        return rep_a, rep_v, ch_d

    def _audit_verify_raw_dat(tag: str, raw_body: str, reqs: list[dict]) -> tuple[dict, dict]:
        sub = tmp_path / f"vdat_{tag}"
        sub.mkdir(parents=True, exist_ok=True)
        inp = sub / "t.inp"
        inp.write_text("*HEADING\nAudit\n", encoding="utf-8")
        (sub / "t.sta").write_text("SUMMARY OF JOB INFORMATION\n  STEP INC ATT ITRS TOT STEP INC\n", encoding="utf-8")
        (sub / "t.log").write_text(" Job finished\n", encoding="utf-8")
        dat = sub / "t.dat"
        dat.write_text(" S T E P       1\n INCREMENT     1\n" + raw_body, encoding="utf-8")
        mesh = sub / "mesh.json"
        mesh.write_text(json.dumps({"inp_sha256": sha256_file(inp), "dat_sha256": sha256_file(dat), "step_sha256": cad_sha}), encoding="utf-8")
        ch_d = {
            "projectName": f"VDAT_{tag}",
            "requiredModes": [{"name": "m", "kind": "physics"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "requirements": reqs,
        }
        cp = sub / "ch.json"
        cp.write_text(json.dumps(ch_d), encoding="utf-8")
        mp = sub / "mf.json"
        mp.write_text(
            json.dumps(
                {
                    "revision": "Rev 1",
                    "geometry": {"stepPath": str(step_p)},
                    "runs": [{"runId": "r", "mode": "m", "unitSystem": "SI-m", "path": str(dat), "meshManifestPath": str(mesh)}],
                }
            ),
            encoding="utf-8",
        )
        ep = sub / "ev.json"
        rep_a = audit_project(cp, mp, out_evidence=ep)
        ev_b = json.loads(ep.read_text(encoding="utf-8"))
        rep_v = verify_package(ch_d, ev_b["evidence"], charter_sha256=sha256_file(cp))
        assert rep_a["outcome"] == rep_v["outcome"]
        return rep_a, rep_v

    # --- V1: Reaction sum and vector norm precision / tampering ---
    req_fx10 = [{"reqId": "R", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "reaction_fx_mN", "maxVal": 10000}]
    req_mag10k = [{"reqId": "R", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "reaction_mag_mN", "maxVal": 10000000}]

    # Raw DAT: 5+5 PROVES; 5.000000000000001+5 and 5.0000005+5 REFUTE!
    assert _audit_verify_raw_dat("v1_5_5", " total force (fx,fy,fz) for set FIXED and time 1\n  5.0 0.0 0.0\n total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n", req_fx10)[0]["outcome"] == "PROVED"
    assert _audit_verify_raw_dat("v1_eps", " total force (fx,fy,fz) for set FIXED and time 1\n  5.000000000000001 0.0 0.0\n total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n", req_fx10)[0]["outcome"] == "REFUTED"
    assert _audit_verify_raw_dat("v1_half_uN", " total force (fx,fy,fz) for set FIXED and time 1\n  5.0000005 0.0 0.0\n total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n", req_fx10)[0]["outcome"] == "REFUTED"

    # JSON FX: rounded aggregate 10 N on 5.0000005+5 MUST REFUTE!
    qs_v1_fx = _extract_q(" total force (fx,fy,fz) for set FIXED and time 1\n  5.0000005 0.0 0.0\n total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n", "v1_fx")
    qs_v1_fx_rnd = [dict(q, value=10.0) if q["quantity_id"] == "reaction_fx_total_net" else q for q in qs_v1_fx]
    assert _audit_verify_json("v1_fx_orig", qs_v1_fx, req_fx10, checked=["reaction_fx"])[0]["outcome"] == "REFUTED"
    assert _audit_verify_json("v1_fx_rnd", qs_v1_fx_rnd, req_fx10, checked=["reaction_fx"])[0]["outcome"] == "REFUTED"

    # JSON MAG: 9995.005+5 with rounded reaction_mag_total_net=10000 MUST REFUTE (while 9995+5 PROVES)!
    qs_v1_mag = _extract_q(" total force (fx,fy,fz) for set FIXED and time 1\n  9995.005 0.0 0.0\n total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n", "v1_mag")
    qs_v1_mag_rnd = [dict(q, value=10000.0) if q["quantity_id"] == "reaction_mag_total_net" else q for q in qs_v1_mag]
    qs_v1_mag_ok = _extract_q(" total force (fx,fy,fz) for set FIXED and time 1\n  9995.0 0.0 0.0\n total force (fx,fy,fz) for set B and time 1\n  5.0 0.0 0.0\n", "v1_mag_ok")
    assert _audit_verify_json("v1_mag_orig", qs_v1_mag, req_mag10k, checked=["reaction_mag"])[0]["outcome"] == "REFUTED"
    assert _audit_verify_json("v1_mag_rnd", qs_v1_mag_rnd, req_mag10k, checked=["reaction_mag"])[0]["outcome"] == "REFUTED"
    assert _audit_verify_json("v1_mag_ok", qs_v1_mag_ok, req_mag10k, checked=["reaction_mag"])[0]["outcome"] == "PROVED"

    # --- V2: Heat balance exact port_sum_mw (JSON tampered AND raw DAT float64 rounding) ---
    req_hp1 = [{"reqId": "H", "type": "runParity", "mode": "m", "runId": "r", "metric": "heat_net_mW", "target": 0, "absTol": 1, "relTolPermille": 0}]
    qs_v2 = _extract_q(" total heat generation for set SINK and time 1\n  -17.0\n total heat generation for set SRC and time 1\n  17.0010005\n", "v2_json")
    qs_v2_rnd = [dict(q, value=0.001) if q["quantity_id"] == "heat_flow_net" else q for q in qs_v2]
    assert _audit_verify_json("v2_orig", qs_v2, req_hp1, checked=["heat_flow"])[0]["outcome"] == "REFUTED"
    assert _audit_verify_json("v2_rnd", qs_v2_rnd, req_hp1, checked=["heat_flow"])[0]["outcome"] == "REFUTED"

    assert _audit_verify_raw_dat("v2_dat_ok", " total heat generation for set SINK and time 1\n  -0.0008\n total heat generation for set SRC and time 1\n  0.0018\n", req_hp1)[0]["outcome"] == "PROVED"
    assert _audit_verify_raw_dat("v2_dat_eps", " total heat generation for set SINK and time 1\n  -0.0008\n total heat generation for set SRC and time 1\n  0.0018000000000000001\n", req_hp1)[0]["outcome"] == "REFUTED"
    assert _audit_verify_raw_dat("v2_dat_hi", " total heat generation for set SINK and time 1\n  -0.0008\n total heat generation for set SRC and time 1\n  0.0018001\n", req_hp1)[0]["outcome"] == "REFUTED"

    # --- V3: Explicit `type="bool"` on physical/dimensional `heat_net_mW` MUST fail closed ---
    tr_a = {
        "schema": "triad_requirement.v1",
        "id": "A",
        "statement": "Heat flow within 1 mW of 0 mW",
        "source_ref": "TZ-V3",
        "mode": "m",
        "load_spec": "steady",
        "target_object": "a",
        "verification_method": "analysis",
        "owner_tool": "engcert",
        "criterion": {"metric": "heat_net_mW", "op": "within", "limit": 0, "unit": "mW", "abs_tol": 1},
        "depends_on": [],
        "analysis_status": "PENDING",
        "experimental_status": "NOT_REQUIRED",
    }
    ap_v3 = tmp_path / "art_v3.json"
    mp_v3 = tmp_path / "mf_v3.json"
    mp_v3.write_text(
        json.dumps({"revision": "R", "geometry": {"stepPath": str(step_p)}, "artifacts": [{"artifactId": "a", "mode": "m", "jsonPath": str(ap_v3), "cadStepShaKeys": ["cad_sha256"]}]}),
        encoding="utf-8",
    )
    ch_v3_bool = {
        "projectName": "V3",
        "requiredModes": [{"name": "m", "kind": "artifact"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "artifactPolicies": {"a": {"extractMetrics": {"heat_net_mW": {"keys": ["q"], "type": "bool"}}}},
        "requirements": [map_triad_requirement_to_charter_req(tr_a, binding={"artifactId": "a"})],
        "triadRequirements": [tr_a],
    }
    cp_v3 = tmp_path / "ch_v3.json"
    cp_v3.write_text(json.dumps(ch_v3_bool), encoding="utf-8")
    for tok in ("true", "false", "0"):
        ap_v3.write_text('{"status":"PASS","cad_sha256":"' + cad_sha + '","q":' + tok + '}', encoding="utf-8")
        with pytest.raises(ValueError, match="type='bool'"):
            audit_project(cp_v3, mp_v3)

    # Explicit `type="bool"` on genuine boolean flag `all_pass` MUST still work!
    ch_v3_flag = {
        "projectName": "V3_flag",
        "requiredModes": [{"name": "m", "kind": "artifact"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "artifactPolicies": {"a": {"extractMetrics": {"all_pass": {"keys": ["q"], "type": "bool"}}}},
        "requirements": [{"reqId": "F", "type": "artifactBound", "mode": "m", "artifactId": "a", "metric": "all_pass", "minVal": 1, "maxVal": 1}],
    }
    cp_v3_flag = tmp_path / "ch_v3_flag.json"
    cp_v3_flag.write_text(json.dumps(ch_v3_flag), encoding="utf-8")
    ap_v3.write_text('{"status":"PASS","cad_sha256":"' + cad_sha + '","q":true}', encoding="utf-8")
    assert audit_project(cp_v3_flag, mp_v3)["outcome"] == "PROVED"
    ap_v3.write_text('{"status":"PASS","cad_sha256":"' + cad_sha + '","q":false}', encoding="utf-8")
    assert audit_project(cp_v3_flag, mp_v3)["outcome"] == "REFUTED"

    # --- V4: Single support names `FIXED`, `FIXED_TOTAL_NET`, `TOTAL_NET` MUST all PROVE ---
    for sup_name in ("FIXED", "FIXED_TOTAL_NET", "TOTAL_NET"):
        rep_a, rep_v = _audit_verify_raw_dat(
            f"v4_{sup_name}",
            f" total force (fx,fy,fz) for set {sup_name} and time 1\n  5.0 0.0 0.0\n",
            req_fx10,
        )
        assert rep_a["outcome"] == "PROVED"
        assert rep_v["outcome"] == "PROVED"

    # --- V5: Lean [value, hiVal] evaluates A=[-1,1], B=[2,4], C=[-3,3] independently on 1.4 mW ---
    tr_b = dict(tr_a, id="B", statement="Heat flow within 1 mW of 3 mW", criterion=dict(tr_a["criterion"], limit=3))
    tr_c = dict(tr_a, id="C", statement="Heat flow within 3 mW of 0 mW", criterion=dict(tr_a["criterion"], limit=0, abs_tol=3))

    # V5a: artifactBound on 1.4 mW
    ap_v5 = tmp_path / "art_v5.json"
    ap_v5.write_text(json.dumps({"status": "PASS", "cad_sha256": cad_sha, "q": 1.4}), encoding="utf-8")
    mp_v5 = tmp_path / "mf_v5.json"
    mp_v5.write_text(
        json.dumps({"revision": "R", "geometry": {"stepPath": str(step_p)}, "artifacts": [{"artifactId": "a", "mode": "m", "jsonPath": str(ap_v5), "cadStepShaKeys": ["cad_sha256"]}]}),
        encoding="utf-8",
    )
    expected_status = {"A": "REFUTED", "B": "REFUTED", "C": "PROVED"}
    expected_mech = {"A": "FAIL", "B": "FAIL", "C": "PASS"}
    for trs in ([tr_c], [tr_a, tr_c], [tr_b, tr_c], [tr_a, tr_b, tr_c], [tr_c, tr_b, tr_a]):
        ch_v5 = {
            "projectName": "V5_art",
            "requiredModes": [{"name": "m", "kind": "artifact"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "artifactPolicies": {"a": {"extractMetrics": {"heat_net_mW": {"keys": ["q"], "scale": 1, "round": "ceil"}}}},
            "requirements": [map_triad_requirement_to_charter_req(t, binding={"artifactId": "a"}) for t in trs],
            "triadRequirements": trs,
        }
        tag = "".join(t["id"] for t in trs)
        cp_v5 = tmp_path / f"ch_v5_art_{tag}.json"
        cp_v5.write_text(json.dumps(ch_v5), encoding="utf-8")
        ep_v5 = tmp_path / f"ev_v5_art_{tag}.json"
        rep_a = audit_project(cp_v5, mp_v5, out_evidence=ep_v5)
        ev_b = json.loads(ep_v5.read_text(encoding="utf-8"))
        rep_v = verify_package(ch_v5, ev_b["evidence"], charter_sha256=sha256_file(cp_v5))
        want_pkg = "PROVED" if all(t["id"] == "C" for t in trs) else "REFUTED"
        for rep in (rep_a, rep_v):
            assert rep["outcome"] == want_pkg
            rows = export_charter_to_triad_requirements(ch_v5, rep)
            assert [(r["id"], r["analysis_status"]) for r in rows] == [(t["id"], expected_status[t["id"]]) for t in trs]
            if mechdfx_tc is not None:
                for row in rows:
                    assert mechdfx_tc.validate_triad_requirement_doc(row)["status"] == expected_mech[row["id"]]

    # V5b: runParity on FEMis -17 / +17.0014 W (= +1.4 mW)
    qs_v5 = _extract_q(" total heat generation for set SINK and time 1\n  -17.0\n total heat generation for set SRC and time 1\n  17.0014\n", "v5_run")
    tr_a_r = dict(tr_a, target_object="r", owner_tool="femis")
    tr_b_r = dict(tr_b, target_object="r", owner_tool="femis")
    tr_c_r = dict(tr_c, target_object="r", owner_tool="femis")
    for trs in ([tr_c_r], [tr_a_r, tr_c_r], [tr_b_r, tr_c_r], [tr_a_r, tr_b_r, tr_c_r], [tr_c_r, tr_b_r, tr_a_r]):
        reqs_r = [
            {
                "reqId": t["id"],
                "type": "runParity",
                "mode": "m",
                "runId": "r",
                "metric": "heat_net_mW",
                "target": int(t["criterion"]["limit"]),
                "absTol": int(t["criterion"]["abs_tol"]),
                "relTolPermille": 0,
            }
            for t in trs
        ]
        tag = "v5_run_" + "".join(t["id"] for t in trs)
        rep_a, rep_v, ch_r = _audit_verify_json(tag, qs_v5, reqs_r, checked=["heat_flow"], triad_reqs=trs)
        want_pkg = "PROVED" if all(t["id"] == "C" for t in trs) else "REFUTED"
        for rep in (rep_a, rep_v):
            assert rep["outcome"] == want_pkg
            rows = export_charter_to_triad_requirements(ch_r, rep)
            assert [(r["id"], r["analysis_status"]) for r in rows] == [(t["id"], expected_status[t["id"]]) for t in trs]
            if mechdfx_tc is not None:
                for row in rows:
                    assert mechdfx_tc.validate_triad_requirement_doc(row)["status"] == expected_mech[row["id"]]


def test_rt37_astra_round7_w1_w2_cad_exact_bounds(tmp_path: Path) -> None:
    """Astra Round 7 regressions:
    - W1: Exact `[lo, hi]` bounds for OCCT CAD metrics (`bbox_x_um`, `total_volume_mm3`, `min_solid_volume_mm3`)
          plus bumped STEP cache schema (`v4.3`): 5.0004x5x5.016 mm MUST REFUTE `<= 5000 um` and `<= 125 mm^3`
          (while exact 5x5x5 mm PROVES `<= 5000 um`).
    - W2: Exact milli-mm^3 volume bounds (`part_vol_milli_mm3`, `total_volume_milli_mm3`) + 4-corner parity in
          Lean `multiMaterialMassParityBounds` and Python `python_gate`: 5.0004x5x5.016 mm (125.410032 mm^3, 3.27‰ > 1‰)
          MUST REFUTE `submodelMassParity` for both named part AND `"*"`; explicit `[125,126]`, `[126,126]`, and
          inverted `[125,124]` MUST ALL REFUTE identically in Lean and Python!
    """
    import copy
    import os
    import shutil
    from bridge.python_gate import check_package_outcome
    from engcert.pipeline import audit_project, sha256_file, verify_package
    from engcert.step_extractor import SCHEMA_VERSION, extract_step_evidence

    assert SCHEMA_VERSION == "engcert.step_evidence.v4.3"
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    assert freecad, "freecadcmd is required for live OCCT STEP regression test"

    def _make_box_step(name: str, dx: float, dy: float, dz: float) -> Path:
        step_out = tmp_path / f"{name}.step"
        maker = tmp_path / f"mk_{name}.py"
        maker.write_text(
            f"import Part\nPart.makeBox({dx!r}, {dy!r}, {dz!r}).exportStep({str(step_out)!r})\n",
            encoding="utf-8",
        )
        iso = tmp_path / f"fc_{name}"
        iso.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, FREECAD_USER_HOME=str(iso), XDG_CONFIG_HOME=str(iso), XDG_DATA_HOME=str(iso), XDG_CACHE_HOME=str(iso))
        proc = subprocess.run([freecad, str(maker)], env=env, capture_output=True, text=True, check=False)
        assert proc.returncode == 0 and step_out.is_file(), proc.stderr
        return step_out

    def _make_1g_run(sub: Path, step_sha: str) -> tuple[Path, Path]:
        sub.mkdir(parents=True, exist_ok=True)
        inp = sub / "t.inp"
        inp.write_text("*HEADING\nMass proof\n", encoding="utf-8")
        (sub / "t.sta").write_text("SUMMARY OF JOB INFORMATION\n  STEP INC ATT ITRS TOT STEP INC\n", encoding="utf-8")
        (sub / "t.log").write_text(" Job finished\n", encoding="utf-8")
        dat = sub / "t.dat"
        dat.write_text(" T O T A L   E F F E C T I V E   M A S S\n  0.001 0.001 0.001 0 0 0\n", encoding="utf-8")
        mesh = sub / "mesh.json"
        mesh.write_text(
            json.dumps({"inp_sha256": sha256_file(inp), "dat_sha256": sha256_file(dat), "step_sha256": step_sha}),
            encoding="utf-8",
        )
        return dat, mesh

    def _run_case(tag: str, step_p: Path, reqs: list[dict], dat: Path, mesh: Path) -> tuple[dict, dict, dict, dict]:
        ch_d = {
            "projectName": f"W_{tag}",
            "requiredModes": [{"name": "m", "kind": "physics"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "requirements": reqs,
        }
        cp = tmp_path / f"ch_{tag}.json"
        cp.write_text(json.dumps(ch_d), encoding="utf-8")
        mp = tmp_path / f"mf_{tag}.json"
        mp.write_text(
            json.dumps(
                {
                    "revision": "R",
                    "geometry": {"stepPath": str(step_p)},
                    "runs": [{"runId": "r", "mode": "m", "unitSystem": "SI-m", "path": str(dat), "meshManifestPath": str(mesh)}],
                }
            ),
            encoding="utf-8",
        )
        ep = tmp_path / f"ev_{tag}.json"
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=tmp_path / "cache")
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_d, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_d, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out, (tag, rep_a["outcome"], rep_v["outcome"], py_out)
        return rep_a, rep_v, ch_d, pkg

    # Exact cube 5x5x5 mm (control)
    step_5 = _make_box_step("box5", 5.0, 5.0, 5.0)
    info_5 = extract_step_evidence(step_5, cache_dir=tmp_path / "cache")
    part_5 = next(iter(info_5["part_volumes_mm3"]))
    dat_5, mesh_5 = _make_1g_run(tmp_path / "run5", info_5["sha256"])

    # Slightly oversized box 5.0004 x 5 x 5.016 mm (5000.4 um, 125.410032 mm^3, 3.27 permille mass error vs 1 g)
    step_over = _make_box_step("box_over", 5.0004, 5.0, 5.016)
    info_over = extract_step_evidence(step_over, cache_dir=tmp_path / "cache")
    part_over = next(iter(info_over["part_volumes_mm3"]))
    dat_over, mesh_over = _make_1g_run(tmp_path / "run_over", info_over["sha256"])

    phys_ok = {"reqId": "P", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "mesh_mass_g", "maxVal": 1}

    # --- W1: CAD upper/lower bounds with exact `[lo, hi]` ---
    assert _run_case("w1_5_x", step_5, [phys_ok, {"reqId": "C", "type": "cadUpperBound", "metric": "bbox_x_um", "maxVal": 5000}], dat_5, mesh_5)[0]["outcome"] == "PROVED"
    assert _run_case("w1_over_x_fail", step_over, [phys_ok, {"reqId": "C", "type": "cadUpperBound", "metric": "bbox_x_um", "maxVal": 5000}], dat_over, mesh_over)[0]["outcome"] == "REFUTED"
    assert _run_case("w1_over_x_ge", step_over, [phys_ok, {"reqId": "C", "type": "cadLowerBound", "metric": "bbox_x_um", "minVal": 5000}], dat_over, mesh_over)[0]["outcome"] == "PROVED"
    assert _run_case("w1_over_x_le5001", step_over, [phys_ok, {"reqId": "C", "type": "cadUpperBound", "metric": "bbox_x_um", "maxVal": 5001}], dat_over, mesh_over)[0]["outcome"] == "PROVED"
    assert _run_case("w1_over_vol", step_over, [phys_ok, {"reqId": "C", "type": "cadUpperBound", "metric": "total_volume_mm3", "maxVal": 125}], dat_over, mesh_over)[0]["outcome"] == "REFUTED"
    assert _run_case("w1_over_minvol", step_over, [phys_ok, {"reqId": "C", "type": "cadUpperBound", "metric": "min_solid_volume_mm3", "maxVal": 125}], dat_over, mesh_over)[0]["outcome"] == "REFUTED"
    assert _run_case("w1_over_vol126", step_over, [phys_ok, {"reqId": "C", "type": "cadUpperBound", "metric": "total_volume_mm3", "maxVal": 126}], dat_over, mesh_over)[0]["outcome"] == "PROVED"

    # --- W2: submodelMassParity on named part AND `"*"` + explicit/inverted volume bounds ---
    mass_5_named = [{"reqId": "M", "type": "submodelMassParity", "mode": "m", "runId": "r", "parts": [{"partName": part_5, "densityKgM3": 8000}], "tolPermille": 1}]
    mass_5_star = [{"reqId": "M", "type": "submodelMassParity", "mode": "m", "runId": "r", "parts": [{"partName": "*", "densityKgM3": 8000}], "tolPermille": 1}]
    assert _run_case("w2_5_named", step_5, mass_5_named, dat_5, mesh_5)[0]["outcome"] == "PROVED"
    assert _run_case("w2_5_star", step_5, mass_5_star, dat_5, mesh_5)[0]["outcome"] == "PROVED"

    mass_over_named = [{"reqId": "M", "type": "submodelMassParity", "mode": "m", "runId": "r", "parts": [{"partName": part_over, "densityKgM3": 8000}], "tolPermille": 1}]
    mass_over_star = [{"reqId": "M", "type": "submodelMassParity", "mode": "m", "runId": "r", "parts": [{"partName": "*", "densityKgM3": 8000}], "tolPermille": 1}]
    rep_ov, _, ch_ov, pkg_ov = _run_case("w2_over_named", step_over, mass_over_named, dat_over, mesh_over)
    assert rep_ov["outcome"] == "REFUTED"
    assert _run_case("w2_over_star", step_over, mass_over_star, dat_over, mesh_over)[0]["outcome"] == "REFUTED"

    # Explicit bounds tampering in verify (both WITH milli key and WITHOUT milli key!)
    for drop_milli in (False, True):
        for lo, hi, want in ((125, 126, "REFUTED"), (126, 126, "REFUTED"), (125, 124, "REFUTED")):
            v = copy.deepcopy(pkg_ov)
            if drop_milli:
                v["cad"]["measurements"] = [m for m in v["cad"]["measurements"] if m["key"] != f"part_vol_milli_mm3:{part_over}"]
            next(m for m in v["cad"]["measurements"] if m["key"] == f"part_vol_mm3:{part_over}").update(value=lo, hiVal=hi)
            assert check_package_outcome(ch_ov, v)[0] == want
            assert verify_package(ch_ov, v)["outcome"] == want
        if drop_milli:
            v_ok = copy.deepcopy(pkg_ov)
            v_ok["cad"]["measurements"] = [m for m in v_ok["cad"]["measurements"] if m["key"] != f"part_vol_milli_mm3:{part_over}"]
            next(m for m in v_ok["cad"]["measurements"] if m["key"] == f"part_vol_mm3:{part_over}").update(value=125, hiVal=125)
            assert check_package_outcome(ch_ov, v_ok)[0] == "PROVED"
            assert verify_package(ch_ov, v_ok)["outcome"] == "PROVED"


def test_rt38_triad11_holes_1_2_3_and_solver_binding(tmp_path):
    """Triad 1.1 Red-Team regressions for all 3 closed external-review holes:
      - Hole #1: Part-pair binding (`groupA`/`groupB` symmetric match, disjointness, STEP existence, `part_pair_binding`)
      - Hole #2: `SolverRun` + raw `analysisKind` binding (forbids modal swap on clearance & thermal metrics,
                 forbids `dg_thermal_um > 0` on static-only run, allows `dg_thermal_um == 0` on static run,
                 forbids unbound `solver_sha256`, forbids manifest `analysisKind` override, enforces 9 FEM checks)
      - Hole #3: Fail-closed `experimental_status == "FAILED"` / `"FAIL"` across `audit`, `verify`, `python_gate`
    """
    from bridge.python_gate import check_package_outcome
    from engcert.pipeline import verify_package
    from engcert.step_extractor import sha256_file

    demo = ROOT / "cases" / "working_clearance_demo"
    fem_demo = ROOT / "examples" / "triad_cryo_shield_demo" / "fem"
    step_p = demo / "shield_s1_vessel.step"
    step_sha = sha256_file(step_p)
    base_ch = json.loads((demo / "charter.json").read_text(encoding="utf-8"))
    base_cad = json.loads((demo / "cad_clearance_ok.json").read_text(encoding="utf-8"))
    base_fem = json.loads((demo / "fem_clearance_proved.json").read_text(encoding="utf-8"))
    thermo_dat = fem_demo / "thermo_fine.dat"
    thermo_mm = demo / "shield_s1_thermo_fine_mesh_manifest.json"
    base_gci_studies = [
        {
            "studyId": "shield_s1_gci",
            "mode": "cryo_4K_70K",
            "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
            "unitSystem": "SI_m_kg_s",
            "formalOrder": 2.0,
            "hValuesMm": [1.0, 2.0, 4.0],
            "finePath": str(fem_demo / "thermo_fine.dat"),
            "medPath": str(fem_demo / "thermo_med.dat"),
            "coarsePath": str(fem_demo / "thermo_coarse.dat"),
            "meshManifestPath": str(demo / "shield_s1_thermo_fine_mesh_manifest.json"),
            "medMeshManifestPath": str(demo / "shield_s1_thermo_med_mesh_manifest.json"),
            "coarseMeshManifestPath": str(demo / "shield_s1_thermo_coarse_mesh_manifest.json"),
        }
    ]

    def _make_ccx_run(sub: Path, *, kind: str) -> tuple[Path, Path]:
        sub.mkdir(parents=True, exist_ok=True)
        inp = sub / f"{kind}.inp"
        dat = sub / f"{kind}.dat"
        sta = sub / f"{kind}.sta"
        log = sub / f"{kind}.log"
        if kind == "modal":
            inp.write_text("*HEADING\nModal spoof\n*STEP\n*FREQUENCY\n3\n*END STEP\n", encoding="utf-8")
            dat.write_text(
                "     E I G E N V A L U E   O U T P U T\n"
                "     MODE NO    EIGENVALUE                       FREQUENCY\n"
                "                                     (RAD/TIME)      (CYCLES/TIME)\n"
                "        1   0.1579137E+06   0.3973835E+03   0.6324555E+02\n",
                encoding="utf-8",
            )
        elif kind == "static_only":
            inp.write_text(
                "*HEADING\nStatic only\n"
                "*NSET, NSET=SHIELD_OUTER\n6\n"
                "*NSET, NSET=VESSEL_INNER\n15\n"
                "*STEP\n*STATIC\n*CLOAD\n1, 1, 100.\n*END STEP\n",
                encoding="utf-8",
            )
            dat.write_text(
                "\n                        S T E P       1\n\n"
                "                                INCREMENT     1\n\n"
                " displacements (vx,vy,vz) for set SHIELD_OUTER and time  0.1000000E+01\n\n"
                "         6  1.000000E-04  0.000000E+00  0.000000E+00\n\n"
                " displacements (vx,vy,vz) for set VESSEL_INNER and time  0.1000000E+01\n\n"
                "        15  0.000000E+00  0.000000E+00  0.000000E+00\n\n"
                " total force (fx,fy,fz) for set FIXED and time  0.1000000E+01\n"
                "        -1.000000E+02  0.000000E+00  0.000000E+00\n",
                encoding="utf-8",
            )
            sta.write_text(
                "SUMMARY OF JOB INFORMATION\n"
                "  STEP      INC     ATT  ITRS     TOT TIME     STEP TIME      INC TIME\n"
                "     1          1     1     1  0.100000E+01  0.100000E+01  0.100000E+01\n",
                encoding="utf-8",
            )
        else:
            raise ValueError(kind)
        if kind != "static_only":
            sta.write_text("SUMMARY OF JOB INFORMATION\n  STEP INC ATT ITRS TOT STEP INC\n", encoding="utf-8")
        log.write_text(" Job finished\n", encoding="utf-8")
        mm = sub / f"{kind}_mesh_manifest.json"
        mm.write_text(
            json.dumps({"step_sha256": step_sha, "inp_sha256": sha256_file(inp), "dat_sha256": sha256_file(dat)}),
            encoding="utf-8",
        )
        return dat, mm

    modal_dat, modal_mm = _make_ccx_run(tmp_path / "run_modal", kind="modal")
    static_dat, static_mm = _make_ccx_run(tmp_path / "run_static", kind="static_only")

    def _run_wc(
        tag: str,
        *,
        ch_d: dict | None = None,
        cad_d: dict | None = None,
        fem_d: dict | None = None,
        run_dat: Path = thermo_dat,
        run_mm: Path = thermo_mm,
        want: str,
    ) -> dict:
        ch_use = copy.deepcopy(base_ch if ch_d is None else ch_d)
        cad_use = copy.deepcopy(base_cad if cad_d is None else cad_d)
        fem_use = copy.deepcopy(base_fem if fem_d is None else fem_d)
        cp = tmp_path / f"ch_{tag}.json"
        cadp = tmp_path / f"cad_{tag}.json"
        femp = tmp_path / f"fem_{tag}.json"
        mp = tmp_path / f"mf_{tag}.json"
        ep = tmp_path / f"ev_{tag}.json"
        cp.write_text(json.dumps(ch_use), encoding="utf-8")
        cadp.write_text(json.dumps(cad_use), encoding="utf-8")
        femp.write_text(json.dumps(fem_use), encoding="utf-8")
        mp.write_text(
            json.dumps(
                {
                    "revision": "Rev 1",
                    "geometry": {"stepPath": str(step_p)},
                    "runs": [
                        {
                            "runId": "shield_s1_thermo",
                            "mode": "cryo_4K_70K",
                            "unitSystem": "SI_m_kg_s",
                            "path": str(run_dat),
                            "meshManifestPath": str(run_mm),
                        }
                    ],
                    "gciStudies": copy.deepcopy(base_gci_studies),
                    "rkdPackages": [],
                    "artifacts": [],
                    "externalChecks": [],
                    "workingClearances": [
                        {
                            "clearanceId": "shield_s1_to_vessel_radial",
                            "cadReportPath": str(cadp),
                            "femReportPath": str(femp),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=tmp_path / "cache")
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_use, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_use, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out == want, (
            tag,
            rep_a["outcome"],
            rep_v["outcome"],
            py_out,
            rep_a["open_obligations"],
        )
        assert rep_a["kernel_verified"] is True
        return rep_a

    # --- Hole #1: Part-Pair Binding ---
    # 1a. Symmetric order swap (A <-> B) in CAD & FEM MUST be PROVED
    cad_sym = copy.deepcopy(base_cad)
    cad_sym["group_a"], cad_sym["group_b"] = ["Vacuum_Vessel"], ["Shield_S1"]
    fem_sym = copy.deepcopy(base_fem)
    fem_sym["group_a"], fem_sym["group_b"] = ["Vacuum_Vessel"], ["Shield_S1"]
    _run_wc("h1_symmetric_ok", cad_d=cad_sym, fem_d=fem_sym, want="PROVED")

    # 1b. Part-pair swap (both CAD and FEM silently report Support_Ring instead of Vacuum_Vessel) -> REFUTED
    cad_swap = copy.deepcopy(base_cad)
    cad_swap["group_b"] = ["Support_Ring"]
    fem_swap = copy.deepcopy(base_fem)
    fem_swap["group_b"] = ["Support_Ring"]
    _run_wc("h1_part_swap", cad_d=cad_swap, fem_d=fem_swap, want="REFUTED")

    # 1c. Overlapping groups (Shield_S1 vs Shield_S1) -> REFUTED
    cad_ov = copy.deepcopy(base_cad)
    cad_ov["group_b"] = ["Shield_S1"]
    fem_ov = copy.deepcopy(base_fem)
    fem_ov["group_b"] = ["Shield_S1"]
    _run_wc("h1_overlap", cad_d=cad_ov, fem_d=fem_ov, want="REFUTED")

    # 1d. Ghost part not present in STEP (even if Charter, CAD, and FEM all agree on Ghost_Part!) -> REFUTED
    ch_ghost = copy.deepcopy(base_ch)
    ch_ghost["requirements"][0]["expectedGroupB"] = ["Ghost_Part_Not_In_STEP"]
    cad_ghost = copy.deepcopy(base_cad)
    cad_ghost["group_b"] = ["Ghost_Part_Not_In_STEP"]
    fem_ghost = copy.deepcopy(base_fem)
    fem_ghost["group_b"] = ["Ghost_Part_Not_In_STEP"]
    _run_wc("h1_ghost_part", ch_d=ch_ghost, cad_d=cad_ghost, fem_d=fem_ghost, want="REFUTED")

    # 1e. Missing `part_pair_binding` in CAD checked_items -> REFUTED
    cad_no_ppb = copy.deepcopy(base_cad)
    cad_no_ppb["triad_envelope"]["checked_items"] = [
        x for x in cad_no_ppb["triad_envelope"]["checked_items"] if x != "part_pair_binding"
    ]
    _run_wc("h1_cad_missing_ppb", cad_d=cad_no_ppb, want="REFUTED")

    # --- Hole #2: SolverRun + raw analysisKind binding ---
    # 2a. Modal run bound to workingClearance (even with matching solver_sha256!) -> REFUTED
    fem_modal_sha = copy.deepcopy(base_fem)
    fem_modal_sha["solver_sha256"] = sha256_file(modal_dat)
    fem_modal_sha["triad_envelope"]["input_sha256"] = sha256_file(modal_dat)
    _run_wc("h2_modal_spoof_claimed_tm", fem_d=fem_modal_sha, run_dat=modal_dat, run_mm=modal_mm, want="REFUTED")
    fem_modal_honest = copy.deepcopy(fem_modal_sha)
    fem_modal_honest["analysis_kind"] = "modal"
    _run_wc("h2_modal_honest", fem_d=fem_modal_honest, run_dat=modal_dat, run_mm=modal_mm, want="REFUTED")

    # 2b. Static-only run with dg_thermal_um > 0 -> REFUTED; with dg_thermal_um == 0 -> PROVED
    fem_static_bad = copy.deepcopy(base_fem)
    fem_static_bad["analysis_kind"] = "static"
    fem_static_bad["solver_sha256"] = sha256_file(static_dat)
    fem_static_bad["triad_envelope"]["input_sha256"] = sha256_file(static_dat)
    _run_wc("h2_static_with_thermal_penalty", fem_d=fem_static_bad, run_dat=static_dat, run_mm=static_mm, want="REFUTED")

    fem_static_ok = copy.deepcopy(fem_static_bad)
    fem_static_ok["dg_thermal_um"] = 0
    fem_static_ok["uncertainty_kind"] = "interval_bound"
    _run_wc("h2_static_zero_thermal_ok", fem_d=fem_static_ok, run_dat=static_dat, run_mm=static_mm, want="PROVED")

    # 2c. Unbound solver_sha256 (wrong hash) -> REFUTED
    fem_unbound = copy.deepcopy(base_fem)
    fem_unbound["solver_sha256"] = "9" * 64
    fem_unbound["triad_envelope"]["input_sha256"] = "9" * 64
    _run_wc("h2_unbound_solver_sha", fem_d=fem_unbound, want="REFUTED")

    # 2d. Missing 1 of the 9 required FEM checked_items -> REFUTED
    fem_8chk = copy.deepcopy(base_fem)
    fem_8chk["triad_envelope"]["checked_items"] = [
        x for x in fem_8chk["triad_envelope"]["checked_items"] if x != "analysis_kind_valid"
    ]
    assert len(fem_8chk["triad_envelope"]["checked_items"]) == 8
    _run_wc("h2_fem_missing_9th_check", fem_d=fem_8chk, want="REFUTED")

    # 2e. Manifest override for `analysisKind` MUST raise ValueError!
    mf_override = tmp_path / "mf_analysis_kind_override.json"
    mf_override.write_text(
        json.dumps(
            {
                "revision": "Rev 1",
                "geometry": {"stepPath": str(step_p)},
                "runs": [
                    {
                        "runId": "shield_s1_thermo",
                        "mode": "cryo_4K_70K",
                        "unitSystem": "SI_m_kg_s",
                        "analysisKind": "thermo_mechanical",
                        "path": str(modal_dat),
                        "meshManifestPath": str(modal_mm),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="analysisKind"):
        audit_project(demo / "charter.json", mf_override, cache_dir=tmp_path / "cache")

    # 2f. Modal run checked under a thermal metric (`max_temp_mK`) -> REFUTED by `metricAllowedForAnalysisKind`
    ch_th_modal = {
        "projectName": "Modal_Under_Thermal_Metric",
        "requiredModes": [{"name": "cryo_4K_70K", "kind": "physics"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [
            {
                "reqId": "TH-MODAL",
                "type": "runUpperBound",
                "mode": "cryo_4K_70K",
                "runId": "modal_spoof",
                "metric": "max_temp_mK",
                "maxVal": 70000,
            }
        ],
    }
    cp_tm = tmp_path / "ch_th_modal.json"
    cp_tm.write_text(json.dumps(ch_th_modal), encoding="utf-8")
    mp_tm = tmp_path / "mf_th_modal.json"
    mp_tm.write_text(
        json.dumps(
            {
                "revision": "Rev 1",
                "geometry": {"stepPath": str(step_p)},
                "runs": [
                    {
                        "runId": "modal_spoof",
                        "mode": "cryo_4K_70K",
                        "unitSystem": "SI_m_kg_s",
                        "path": str(modal_dat),
                        "meshManifestPath": str(modal_mm),
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    ep_tm = tmp_path / "ev_th_modal.json"
    rep_tm = audit_project(cp_tm, mp_tm, out_evidence=ep_tm, cache_dir=tmp_path / "cache")
    pkg_tm = json.loads(ep_tm.read_text(encoding="utf-8"))["evidence"]
    # Even if someone injects a fake max_temp_mK=65000 into the modal run in verify, Lean rejects analysisKind=modal!
    pkg_tm_inj = copy.deepcopy(pkg_tm)
    pkg_tm_inj["runs"][0]["metrics"].append({"key": "max_temp_mK", "value": 65000, "hiVal": 65000})
    assert rep_tm["outcome"] == "REFUTED"
    assert verify_package(ch_th_modal, pkg_tm_inj)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_th_modal, pkg_tm_inj)[0] == "REFUTED"

    # --- Hole #3: Failed Physical Hardware Test (`experimental_status == "FAILED"` / `"FAIL"`) ---
    ch_hw_failed = copy.deepcopy(base_ch)
    ch_hw_failed["triadRequirements"][0]["experimental_status"] = "FAILED"
    rep_hw1 = _run_wc("h3_treq_failed", ch_d=ch_hw_failed, want="REFUTED")
    assert any(
        w["code"] == "EXPERIMENTAL_VERIFICATION_FAILED" and w["severity"] == "ERROR"
        for w in rep_hw1["completeness_warnings"]
    )
    assert any("[CHARTER/HARDWARE] Failed physical hardware test(s):" in ob for ob in rep_hw1["open_obligations"])

    ch_hw_req_fail = copy.deepcopy(base_ch)
    ch_hw_req_fail.pop("triadRequirements", None)
    ch_hw_req_fail["requirements"][0]["experimentalStatus"] = "FAIL"
    rep_hw2 = _run_wc("h3_req_fail", ch_d=ch_hw_req_fail, want="REFUTED")
    assert any(
        w["code"] == "EXPERIMENTAL_VERIFICATION_FAILED" and w["severity"] == "ERROR"
        for w in rep_hw2["completeness_warnings"]
    )

    # IN_PROGRESS remains non-blocking INFO warning -> PROVED
    ch_hw_ip = copy.deepcopy(base_ch)
    ch_hw_ip["triadRequirements"][0]["experimental_status"] = "IN_PROGRESS"
    rep_hw3 = _run_wc("h3_in_progress_ok", ch_d=ch_hw_ip, want="PROVED")
    assert any(
        w["code"] == "EXPERIMENTAL_VERIFICATION_OPEN" and w["severity"] == "INFO"
        for w in rep_hw3["completeness_warnings"]
    )


def test_rt39_astra_triad11_round1_all(tmp_path):
    """Direct regressions for EVERY Astra Triad 1.1 Round-1 finding:
    E1 (live OCCT re-verification of measured_cad), E2 (pre-extracted JSON analysis_kind/raw bundle),
    E3 (forbid buckling for reaction_* unless prestressed), E4/E5/E8 (experimental_status aliases,
    mapping propagation, export merge + stale report guard, open warnings), X1/X2 (CCX & MAPDL
    analysis_kind conflicts & comments), E9/F2/F3 (snake_case, strict source_nsets, unit_system parity),
    E7/P2 (CI micromamba & CLI v4.4 help).
    """
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import detect_analysis_kind
    from engcert.pipeline import _validate_working_clearance_envelope, verify_package
    from engcert.requirements import (
        compute_completeness_warnings,
        export_charter_to_triad_requirements,
        map_triad_requirement_to_charter_req,
        validate_triad_requirement,
    )
    from engcert.step_extractor import sha256_file

    demo = ROOT / "cases" / "working_clearance_demo"
    cryo_demo = ROOT / "examples" / "triad_cryo_shield_demo"
    step_p = demo / "shield_s1_vessel.step"
    base_ch = json.loads((demo / "charter.json").read_text(encoding="utf-8"))
    base_cad = json.loads((demo / "cad_clearance_ok.json").read_text(encoding="utf-8"))
    base_fem = json.loads((demo / "fem_clearance_proved.json").read_text(encoding="utf-8"))
    thermo_dat = cryo_demo / "fem" / "thermo_fine.dat"
    thermo_mm = demo / "shield_s1_thermo_fine_mesh_manifest.json"
    base_gci_e = [
        {
            "studyId": "shield_s1_gci",
            "mode": "cryo_4K_70K",
            "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
            "unitSystem": "SI_m_kg_s",
            "formalOrder": 2.0,
            "hValuesMm": [1.0, 2.0, 4.0],
            "finePath": str(cryo_demo / "fem" / "thermo_fine.dat"),
            "medPath": str(cryo_demo / "fem" / "thermo_med.dat"),
            "coarsePath": str(cryo_demo / "fem" / "thermo_coarse.dat"),
            "meshManifestPath": str(demo / "shield_s1_thermo_fine_mesh_manifest.json"),
            "medMeshManifestPath": str(demo / "shield_s1_thermo_med_mesh_manifest.json"),
            "coarseMeshManifestPath": str(demo / "shield_s1_thermo_coarse_mesh_manifest.json"),
        }
    ]

    def _run_wc(
        tag: str,
        *,
        ch_d: dict | None = None,
        cad_d: dict | None = None,
        fem_d: dict | None = None,
        step_use: Path = step_p,
        run_path: Path = thermo_dat,
        run_mm: Path | None = thermo_mm,
        want: str,
    ) -> tuple[dict, dict]:
        ch_use = copy.deepcopy(base_ch if ch_d is None else ch_d)
        cad_use = copy.deepcopy(base_cad if cad_d is None else cad_d)
        fem_use = copy.deepcopy(base_fem if fem_d is None else fem_d)
        cp = tmp_path / f"ch_{tag}.json"
        cadp = tmp_path / f"cad_{tag}.json"
        femp = tmp_path / f"fem_{tag}.json"
        mp = tmp_path / f"mf_{tag}.json"
        ep = tmp_path / f"ev_{tag}.json"
        cp.write_text(json.dumps(ch_use), encoding="utf-8")
        cadp.write_text(json.dumps(cad_use), encoding="utf-8")
        femp.write_text(json.dumps(fem_use), encoding="utf-8")
        run_spec: dict = {
            "runId": "shield_s1_thermo",
            "mode": "cryo_4K_70K",
            "unitSystem": "SI_m_kg_s",
            "path": str(run_path),
        }
        if run_mm is not None:
            run_spec["meshManifestPath"] = str(run_mm)
        mp.write_text(
            json.dumps(
                {
                    "revision": "Rev 1",
                    "geometry": {"stepPath": str(step_use)},
                    "runs": [run_spec],
                    "gciStudies": copy.deepcopy(base_gci_e) if step_use == step_p else [],
                    "rkdPackages": [],
                    "artifacts": [],
                    "externalChecks": [],
                    "workingClearances": [
                        {
                            "clearanceId": "shield_s1_to_vessel_radial",
                            "cadReportPath": str(cadp),
                            "femReportPath": str(femp),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=tmp_path / "cache")
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_use, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_use, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out == want, (
            tag,
            rep_a["outcome"],
            rep_v["outcome"],
            py_out,
            rep_a["open_obligations"],
        )
        return rep_a, pkg

    # --- E1: Relabeled CAD witness claiming 7499 um on Rev A (live OCCT gap = 1500 um) -> REFUTED ---
    rev_a_step = cryo_demo / "cad" / "cryo_shield_rev_a.step"
    rev_a_sha = sha256_file(rev_a_step)
    cad_relabel = copy.deepcopy(base_cad)
    cad_relabel["cad_sha256"] = rev_a_sha
    cad_relabel["triad_envelope"]["cad_sha256"] = rev_a_sha
    cad_relabel["g_cad_min_um"] = 7499
    fem_reva = copy.deepcopy(base_fem)
    fem_reva["cad_sha256"] = rev_a_sha
    fem_reva["triad_envelope"]["cad_sha256"] = rev_a_sha
    mm_reva = tmp_path / "mm_reva.json"
    mm_reva.write_text(
        json.dumps(
            {
                "step_sha256": rev_a_sha,
                "inp_sha256": sha256_file(thermo_dat.with_suffix(".inp")),
                "dat_sha256": sha256_file(thermo_dat),
            }
        ),
        encoding="utf-8",
    )
    ch_reva = copy.deepcopy(base_ch)
    ch_reva["allowedDetachedParts"] = ["Shield_S1"]
    rep_e1, _ = _run_wc(
        "e1_relabeled_cad",
        ch_d=ch_reva,
        cad_d=cad_relabel,
        fem_d=fem_reva,
        step_use=rev_a_step,
        run_mm=mm_reva,
        want="REFUTED",
    )
    assert rep_e1["extraction"]["workingClearances"][0]["cadEnvelopeValid"] is False

    # --- E2: Pre-extracted solver_evidence JSON cannot self-certify analysis_kind or qualify WC ---
    modal_dat = cryo_demo / "fem" / "modal_shield.dat"
    modal_sha = sha256_file(modal_dat)
    bad_json_run = tmp_path / "spoof_solver.json"
    bad_json_run.write_text(
        json.dumps(
            {
                "status": "QUALIFIED",
                "triad_envelope": {
                    "schema": "triad_envelope.v1",
                    "tool": "femis",
                    "tool_version": "1.5.0",
                    "check_type": "solver_evidence",
                    "revision": "Rev 1",
                    "cad_sha256": sha256_file(step_p),
                    "input_sha256": modal_sha,
                    "modes_checked": ["cryo_4K_70K"],
                    "checked_items": ["solver_health"],
                    "skipped_checks": [],
                    "open_limitations": [],
                    "status": "QUALIFIED",
                },
                "evidence": {
                    "solver": "CalculiX",
                    "analysis_kind": "thermo_mechanical",
                    "analysis_kinds": ["modal"],
                    "primary_artifact": {"sha256": modal_sha},
                    "diagnostics": {"errors": 0, "run_completed": True},
                    "results": {"modes_hz": [{"mode": 1, "freq_hz": 488.8}]},
                    "quantities": [
                        {
                            "schema": "femis.quantity.v1",
                            "quantity_id": "mode_1_hz",
                            "value": 488.8,
                            "unit": "Hz",
                            "status": "QUALIFIED",
                            "provenance": "computed_solver",
                            "source_sha256": modal_sha,
                            "cad_sha256": sha256_file(step_p),
                            "mode": "cryo_4K_70K",
                            "purpose": "absolute_accuracy",
                            "step": 1,
                            "increment": 1,
                            "time": 1.0,
                            "uncertainty": {"kind": "gci_bound", "half_width": 0.01, "unit": "Hz"},
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    fem_e2 = copy.deepcopy(base_fem)
    fem_e2["solver_sha256"] = modal_sha
    fem_e2["triad_envelope"]["input_sha256"] = modal_sha
    _run_wc("e2_json_spoof", fem_d=fem_e2, run_path=bad_json_run, run_mm=None, want="REFUTED")

    # --- E3: reaction_* on buckling MUST be REFUTED unless hasPrestressedStaticStep=True ---
    rep_ok, pkg_ok = _run_wc("e3_base_ok", want="PROVED")
    for typ in ("runUpperBound", "runLowerBound", "runParity", "intervalUpperBound", "intervalLowerBound"):
        ch_e3 = {
            "projectName": f"E3_{typ}",
            "requiredModes": [{"name": "cryo_4K_70K", "kind": "physics"}],
            "allowedDetachedParts": [],
            "allowedCollisions": [],
            "requirements": [
                {
                    "reqId": "R_E3",
                    "type": typ,
                    "mode": "cryo_4K_70K",
                    "runId": "shield_s1_thermo",
                    "metric": "reaction_fx_mN",
                    "minVal": 45,
                    "maxVal": 55,
                    "target": 50,
                    "absTol": 1,
                    "relTolPermille": 0,
                    "limit": 55 if "Upper" in typ else 45,
                    "allowedUncertaintyKinds": ["gci_bound"],
                }
            ],
        }
        pkg_e3 = copy.deepcopy(pkg_ok)
        pkg_e3["workingClearances"] = []
        pkg_e3["runs"][0].update(
            analysisKind="buckling",
            hasPrestressedStaticStep=False,
            metrics=[{"key": "reaction_fx_mN", "value": 50}, {"key": "max_disp_um", "value": 50}],
            intervals=[
                {
                    "metric": "reaction_fx_mN",
                    "nominal": 50,
                    "halfWidth": 1,
                    "uncertaintyKind": "gciBound",
                    "provenance": "computedSolver",
                }
            ],
        )
        assert verify_package(ch_e3, pkg_e3)["outcome"] == "REFUTED"
        assert check_package_outcome(ch_e3, pkg_e3)[0] == "REFUTED"

    # Prestressed buckling allows reaction_fx_mN, but STILL rejects max_disp_um!
    pkg_e3_pre = copy.deepcopy(pkg_e3)
    pkg_e3_pre["runs"][0]["hasPrestressedStaticStep"] = True
    ch_e3_rx = {
        "projectName": "E3_Prestress_Rx",
        "requiredModes": [{"name": "cryo_4K_70K", "kind": "physics"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [
            {"reqId": "R_RX", "type": "runUpperBound", "mode": "cryo_4K_70K", "runId": "shield_s1_thermo", "metric": "reaction_fx_mN", "maxVal": 55}
        ],
    }
    assert verify_package(ch_e3_rx, pkg_e3_pre)["outcome"] == "PROVED"
    assert check_package_outcome(ch_e3_rx, pkg_e3_pre)[0] == "PROVED"
    ch_e3_disp = copy.deepcopy(ch_e3_rx)
    ch_e3_disp["requirements"][0]["metric"] = "max_disp_um"
    assert verify_package(ch_e3_disp, pkg_e3_pre)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_e3_disp, pkg_e3_pre)[0] == "REFUTED"

    # --- E4 + E5 + E8: experimental_status aliases, conflicts, mapping propagation, stale export, open warnings ---
    # E4: camelCase experimentalStatus on triadRequirements & dual conflicting aliases on requirements
    ch_camel = copy.deepcopy(base_ch)
    del ch_camel["triadRequirements"][0]["experimental_status"]
    ch_camel["triadRequirements"][0]["experimentalStatus"] = "FAILED"
    _run_wc("e4_triad_only_camel", ch_d=ch_camel, want="REFUTED")

    ch_dual = copy.deepcopy(base_ch)
    ch_dual["requirements"][0].update(experimentalStatus="PASS", experimental_status="FAILED")
    rep_dual, _ = _run_wc("e4_dual_conflict", ch_d=ch_dual, want="REFUTED")
    assert any(w["code"] == "EXPERIMENTAL_VERIFICATION_FAILED" and w["severity"] == "ERROR" for w in rep_dual["completeness_warnings"])
    assert not any(w["code"] == "EXPERIMENTAL_VERIFICATION_OPEN" for w in rep_dual["completeness_warnings"])

    # E5: map_triad_requirement_to_charter_req preserves FAILED; export merges FAILED & blocks stale report!
    t_fail = validate_triad_requirement(dict(base_ch["triadRequirements"][0], experimental_status="FAILED"))
    mapped = map_triad_requirement_to_charter_req(t_fail, binding=base_ch["requirements"][0])
    assert mapped is not None and mapped["experimentalStatus"] == "FAILED"
    ch_mapped = copy.deepcopy(base_ch)
    ch_mapped["triadRequirements"] = []
    ch_mapped["requirements"] = [mapped]
    _run_wc("e5_mapped_failed", ch_d=ch_mapped, want="REFUTED")

    # Stale PROVED report from base_ch CANNOT export PROVED when Charter now has FAILED!
    ch_after_fail = copy.deepcopy(base_ch)
    ch_after_fail["triadRequirements"][0]["experimental_status"] = "PASS"
    ch_after_fail["requirements"][0]["experimentalStatus"] = "FAILED"
    exp_rows = export_charter_to_triad_requirements(ch_after_fail, rep_ok)
    assert exp_rows[0]["experimental_status"] == "FAILED"
    assert exp_rows[0]["analysis_status"] != "PROVED"

    # E8: explicit PENDING_HARDWARE / IN_PROGRESS emits INFO even without verification_method='test'
    for st_open in ("PENDING_HARDWARE", "IN_PROGRESS"):
        ch_open = copy.deepcopy(base_ch)
        ch_open["triadRequirements"] = []
        ch_open["requirements"][0]["experimentalStatus"] = st_open
        ws_o = compute_completeness_warnings(ch_open)
        assert any(w["code"] == "EXPERIMENTAL_VERIFICATION_OPEN" and w["severity"] == "INFO" for w in ws_o)

    # --- X1 + X2: CalculiX & MAPDL analysis_kind conflict & comment handling ---
    # X1: hybrid (thermo .inp + modal .dat), heatStatic, plainBanner, ccxCommentOnly -> unknown!
    x1_dir = tmp_path / "x1"
    x1_dir.mkdir()
    th_inp_txt = (cryo_demo / "fem" / "thermo_fine.inp").read_text(encoding="utf-8")
    (x1_dir / "hybrid.inp").write_text(th_inp_txt, encoding="utf-8")
    (x1_dir / "hybrid.dat").write_text(modal_dat.read_text(encoding="utf-8"), encoding="utf-8")
    assert detect_analysis_kind({}, solver="CalculiX", solver_path=x1_dir / "hybrid.dat", inp_path=x1_dir / "hybrid.inp", include_files=[], is_json_report=False) == "unknown"

    (x1_dir / "heat_static.inp").write_text("*STEP\n*HEAT TRANSFER\n*END STEP\n*STEP\n*STATIC\n*END STEP\n", encoding="utf-8")
    (x1_dir / "heat_static.dat").write_text((cryo_demo / "fem" / "thermo_fine.dat").read_text(encoding="utf-8"), encoding="utf-8")
    assert detect_analysis_kind({}, solver="CalculiX", solver_path=x1_dir / "heat_static.dat", inp_path=x1_dir / "heat_static.inp", include_files=[], is_json_report=False) == "unknown"

    (x1_dir / "comment_only.inp").write_text("** *STATIC\n", encoding="utf-8")
    (x1_dir / "comment_only.dat").write_text((cryo_demo / "fem" / "thermo_fine.dat").read_text(encoding="utf-8"), encoding="utf-8")
    assert detect_analysis_kind({}, solver="CalculiX", solver_path=x1_dir / "comment_only.dat", inp_path=x1_dir / "comment_only.inp", include_files=[], is_json_report=False) == "unknown"

    # X2: MAPDL comments, numeric ANTYPE,2, MODAL ANALYSIS + PRNSOL,U, TUNIF
    x2_dir = tmp_path / "x2"
    x2_dir.mkdir()
    for fname, body, exp_ak in (
        ("c_modal.out", "! ANTYPE,MODAL\nANTYPE,STATIC\nPRNSOL,U\nRUN COMPLETED\n", "static"),
        ("c_buckle.out", "! ANTYPE,BUCKLE\nANTYPE,STATIC\nPRNSOL,U\nRUN COMPLETED\n", "static"),
        ("modal_u.out", "MODAL ANALYSIS\nPRNSOL,U\nRUN COMPLETED\n", "unknown"),
        ("tunif.out", "ANTYPE,STATIC\nTUNIF,70\nPRNSOL,U\nRUN COMPLETED\n", "thermoMechanical"),
        ("antype2_conflict.out", "ANTYPE,2\nANTYPE,STATIC\nPRNSOL,U\nRUN COMPLETED\n", "unknown"),
    ):
        fp = x2_dir / fname
        fp.write_text(body, encoding="utf-8")
        assert detect_analysis_kind({}, solver="Ansys MAPDL", solver_path=fp, inp_path=None, include_files=[], is_json_report=False) == exp_ak, fname

    # --- E9 + F2/F3: camelCase analysis_kind rejected, strict source_nsets, unit_system parity ---
    fem_camel = copy.deepcopy(base_fem)
    fem_camel["analysis_kind"] = "thermoMechanical"
    _run_wc("e9_camel_ak", fem_d=fem_camel, want="REFUTED")

    for bad_sn in (
        {},
        {"nset_a": "A", "nset_b": "B"},
        {"nset_a": "A", "nset_b": "B", "method": "directional", "extra": "x"},
        {"nset_a": " A", "nset_b": "B", "method": "directional"},
        {"nset_a": "VESSEL_INNER", "nset_b": "vessel_inner", "method": "directional"},
        {"nset_a": "A", "nset_b": "B", "method": "bogus"},
    ):
        f_bad = copy.deepcopy(base_fem)
        f_bad["source_nsets"] = bad_sn
        ok_env, _ = _validate_working_clearance_envelope(
            f_bad,
            expected_schema="working_clearance_fem.v1",
            expected_tool="femis",
            expected_check_type="working_clearance_fem",
        )
        assert ok_env is False, bad_sn

    fem_us_bad = copy.deepcopy(base_fem)
    fem_us_bad["unit_system"] = "MM-N-tonne-s"
    _run_wc("e9_unit_mismatch", fem_d=fem_us_bad, want="REFUTED")

    fem_us_ok = copy.deepcopy(base_fem)
    fem_us_ok["unit_system"] = "SI-m"
    fem_us_ok["source_nsets"] = {"nset_a": "SHIELD_OUTER", "nset_b": "VESSEL_INNER", "method": "directional", "direction": "+x"}
    _run_wc("e9_unit_and_nsets_ok", fem_d=fem_us_ok, want="PROVED")

    # --- E7 & P2 hygiene ---
    ci_txt = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "setup-micromamba@v2" in ci_txt
    assert "apt-get install -y freecad" not in ci_txt
    assert "examples/triad_cryo_shield_demo/run_demo.py" in ci_txt
    help_proc = subprocess.run([sys.executable, str(ROOT / "bin" / "eng-cert"), "--help"], capture_output=True, text=True, check=True)
    assert "v4.5.0 / Triad 1.2" in help_proc.stdout
    assert "34 universal" in help_proc.stdout


def test_rt40_astra_triad11_round2_all(tmp_path: Path):
    """Direct red-team regressions for ALL Astra Triad 1.1 Round-2 findings (Q1, Q2, Q6, Q7, Q8, Q9, Q10, Q12, Q13)."""
    import hashlib
    import shutil
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import detect_analysis_kind_details, extract_solver_run
    from engcert.pipeline import audit_project, verify_package
    from engcert.step_extractor import _CLEARANCE_SCHEMA_VERSION, _cache_payload_digest, sha256_file

    cryo = ROOT / "examples" / "triad_cryo_shield_demo"
    fem_dir = cryo / "fem"
    rev_b_step = cryo / "cad" / "cryo_shield_rev_b.step"
    rev_a_step = cryo / "cad" / "cryo_shield_rev_a.step"
    rev_b_sha = sha256_file(rev_b_step)
    rev_a_sha = sha256_file(rev_a_step)
    fine_dat = fem_dir / "thermo_fine.dat"
    med_dat = fem_dir / "thermo_med.dat"
    coarse_dat = fem_dir / "thermo_coarse.dat"
    fine_sha = sha256_file(fine_dat)

    base_ch = json.loads((cryo / "charter.json").read_text(encoding="utf-8"))
    base_cad_b = {
        "schema": "working_clearance_cad.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "g_cad_min_um": 2999,
        "dg_mfg_um": 350,
        "dg_asm_um": 250,
        "provenance": {
            "g_cad_min_um": "measured_cad",
            "dg_mfg_um": "extracted_drawing",
            "dg_asm_um": "confirmed_engineer",
        },
        "status": "PASS",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "mechdfx",
            "tool_version": "0.6.0",
            "check_type": "working_clearance_cad",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": rev_b_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": ["g_cad_min_um", "dg_mfg_um", "dg_asm_um", "part_pair_binding"],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "PASS",
        },
    }
    base_fem_b = {
        "schema": "working_clearance_fem.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "solver_sha256": fine_sha,
        "mode": "cryo_4K_70K",
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "analysis_kind": "thermo_mechanical",
        "dg_thermal_um": 485,
        "dg_mech_um": 0,
        "u_num_um": 3,
        "uncertainty_kind": "gci_bound",
        "unit_system": "SI-m",
        "source_nsets": {
            "nset_a": "SHIELD_OUTER",
            "nset_b": "VESSEL_INNER",
            "method": "directional",
            "direction": "+x",
        },
        "provenance": {
            "dg_thermal_um": "computed_solver",
            "dg_mech_um": "computed_solver",
            "u_num_um": "computed_solver",
        },
        "status": "QUALIFIED",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "femis",
            "tool_version": "1.5.0",
            "check_type": "working_clearance_fem",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": fine_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": [
                "clearance_penalties_nonnegative",
                "uncertainty_kind_valid",
                "hash_binding",
                "part_pair_declared",
                "provenance_non_agent_assumption",
                "load_drift_not_contaminated",
                "gci_positive_bound",
                "analysis_kind_valid",
                "vv_qualification_declared",
            ],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "QUALIFIED",
        },
    }
    base_mf_b = {
        "revision": "Rev B",
        "geometry": {"stepPath": str(rev_b_step)},
        "runs": [
            {
                "runId": "thermo_fine",
                "mode": "cryo_4K_70K",
                "unitSystem": "SI_m_kg_s",
                "path": str(fine_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
            }
        ],
        "gciStudies": [
            {
                "studyId": "cryo_disp_gci",
                "mode": "cryo_4K_70K",
                "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
                "unitSystem": "SI_m_kg_s",
                "formalOrder": 2.0,
                "hValuesMm": [1.0, 2.0, 4.0],
                "finePath": str(fine_dat),
                "medPath": str(med_dat),
                "coarsePath": str(coarse_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
                "medMeshManifestPath": str(fem_dir / "thermo_med_mesh_manifest_rev_b.json"),
                "coarseMeshManifestPath": str(fem_dir / "thermo_coarse_mesh_manifest_rev_b.json"),
            }
        ],
        "rkdPackages": [],
        "artifacts": [],
        "externalChecks": [],
        "workingClearances": [],
    }

    def _run_case(
        tag: str,
        *,
        ch_d: dict | None = None,
        mf_d: dict | None = None,
        cad_d: dict | None = None,
        fem_d: dict | None = None,
        cache_dir: Path | None = None,
        want: str,
    ) -> tuple[dict, dict]:
        d = tmp_path / tag
        d.mkdir(parents=True, exist_ok=True)
        ch_u = copy.deepcopy(base_ch if ch_d is None else ch_d)
        mf_u = copy.deepcopy(base_mf_b if mf_d is None else mf_d)
        cad_u = copy.deepcopy(base_cad_b if cad_d is None else cad_d)
        fem_u = copy.deepcopy(base_fem_b if fem_d is None else fem_d)
        cp = d / "charter.json"
        cadp = d / "cad.json"
        femp = d / "fem.json"
        mp = d / "manifest.json"
        ep = d / "evidence.json"
        cp.write_text(json.dumps(ch_u), encoding="utf-8")
        cadp.write_text(json.dumps(cad_u), encoding="utf-8")
        femp.write_text(json.dumps(fem_u), encoding="utf-8")
        mf_u["workingClearances"] = [
            {
                "clearanceId": "shield_s1_to_vessel_radial",
                "cadReportPath": str(cadp),
                "femReportPath": str(femp),
            }
        ]
        mp.write_text(json.dumps(mf_u), encoding="utf-8")
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=cache_dir or (tmp_path / "shared_cache"))
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_u, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_u, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out == want, (
            tag, rep_a["outcome"], rep_v["outcome"], py_out, rep_a["open_obligations"]
        )
        return rep_a, pkg

    # Control: Rev B -> PROVED
    _, base_pkg = _run_case("q_control_rev_b", want="PROVED")

    # --- Q1: NSET swap without sign flip (A2 reversedSets) & sign flip without NSET swap (B1 negX) -> REFUTED ---
    ch_2200 = copy.deepcopy(base_ch)
    ch_2200["requirements"][-1]["gReqUm"] = 2200
    ch_2200["triadRequirements"][0]["criterion"]["limit"] = 2200.0

    fem_rev_sets = copy.deepcopy(base_fem_b)
    fem_rev_sets["dg_thermal_um"] = 0
    fem_rev_sets["source_nsets"] = {"nset_a": "VESSEL_INNER", "nset_b": "SHIELD_OUTER", "method": "directional", "direction": "+x"}
    _run_case("q1_reversed_sets", ch_d=ch_2200, fem_d=fem_rev_sets, want="REFUTED")

    fem_neg_x = copy.deepcopy(base_fem_b)
    fem_neg_x["dg_thermal_um"] = 0
    fem_neg_x["source_nsets"] = {"nset_a": "SHIELD_OUTER", "nset_b": "VESSEL_INNER", "method": "directional", "direction": "-x"}
    _run_case("q1_neg_x", ch_d=ch_2200, fem_d=fem_neg_x, want="REFUTED")

    # Positive control: simultaneous swap + direction inversion -> orientation valid (PROVED at 1000, REFUTED at 2200)
    fem_both_inv = copy.deepcopy(base_fem_b)
    fem_both_inv["source_nsets"] = {"nset_a": "VESSEL_INNER", "nset_b": "SHIELD_OUTER", "method": "directional", "direction": "-x"}
    _run_case("q1_reverse_normal_ok", fem_d=fem_both_inv, want="PROVED")
    _run_case("q1_reverse_normal_2200", ch_d=ch_2200, fem_d=fem_both_inv, want="REFUTED")

    # --- Q2: Smaller u_num_um from other QoI / edited gci_fine_abs -> REFUTED (even at threshold 1913!) ---
    ch_1913 = copy.deepcopy(base_ch)
    ch_1913["requirements"][-1]["gReqUm"] = 1913
    ch_1913["triadRequirements"][0]["criterion"]["limit"] = 1913.0
    _run_case("q2_honest_1913_indet", ch_d=ch_1913, want="INDETERMINATE")

    fem_small_u = copy.deepcopy(base_fem_b)
    fem_small_u["u_num_um"] = 1  # B1 otherQoI / edited
    _run_case("q2_other_qoi_u1", ch_d=ch_1913, fem_d=fem_small_u, want="REFUTED")

    # Tampering gciFineAbsUmCeil down to 1 in verify JSON -> caught by Lean algebraic invariant!
    pkg_tamper_gci = copy.deepcopy(base_pkg)
    pkg_tamper_gci["gci"][0]["gciFineAbsUmCeil"] = 1
    pkg_tamper_gci["workingClearances"][0]["fem"]["uNumUm"] = 1
    assert verify_package(ch_1913, pkg_tamper_gci)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1913, pkg_tamper_gci)[0] == "REFUTED"

    # --- Q6: Pre-seeded valid-checksum step_clr_*.json in --cache-dir (B8 providedCache) MUST be ignored! ---
    poisoned_cache = tmp_path / "poisoned_cache"
    poisoned_cache.mkdir()
    pair_key = sorted([["Shield_S1"], ["Vacuum_Vessel"]])
    ckey = hashlib.sha256(
        json.dumps(
            {"schema": _CLEARANCE_SCHEMA_VERSION, "sha256": rev_a_sha, "pair": pair_key, "vol_tol_mm3": 0.001},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:24]
    poison_payload = {
        "schema": _CLEARANCE_SCHEMA_VERSION,
        "sha256": rev_a_sha,
        "pair": pair_key,
        "vol_tol_mm3": 0.001,
        "cached": False,
        "ok": True,
        "collision": False,
        "min_dist_mm": 7.5,
        "min_dist_um_floor": 7499,
    }
    poison_payload["cache_digest"] = _cache_payload_digest(poison_payload)
    (poisoned_cache / f"step_clr_{ckey}.json").write_text(json.dumps(poison_payload, indent=2), encoding="utf-8")

    cad_reva_spoof = copy.deepcopy(base_cad_b)
    cad_reva_spoof["cad_sha256"] = rev_a_sha
    cad_reva_spoof["triad_envelope"]["cad_sha256"] = rev_a_sha
    cad_reva_spoof["triad_envelope"]["input_sha256"] = rev_a_sha
    cad_reva_spoof["triad_envelope"]["revision"] = "Rev A"
    cad_reva_spoof["g_cad_min_um"] = 7499
    fem_reva = copy.deepcopy(base_fem_b)
    fem_reva["cad_sha256"] = rev_a_sha
    fem_reva["triad_envelope"]["cad_sha256"] = rev_a_sha
    fem_reva["triad_envelope"]["revision"] = "Rev A"
    mf_reva = copy.deepcopy(base_mf_b)
    mf_reva["geometry"]["stepPath"] = str(rev_a_step)
    mf_reva["runs"][0]["meshManifestPath"] = str(fem_dir / "thermo_fine_mesh_manifest_rev_a.json")
    mf_reva["gciStudies"][0]["meshManifestPath"] = str(fem_dir / "thermo_fine_mesh_manifest_rev_a.json")
    mf_reva["gciStudies"][0]["medMeshManifestPath"] = str(fem_dir / "thermo_med_mesh_manifest_rev_a.json")
    mf_reva["gciStudies"][0]["coarseMeshManifestPath"] = str(fem_dir / "thermo_coarse_mesh_manifest_rev_a.json")
    rep_q6, _ = _run_case("q6_provided_cache", mf_d=mf_reva, cad_d=cad_reva_spoof, fem_d=fem_reva, cache_dir=poisoned_cache, want="REFUTED")
    assert rep_q6["extraction"]["workingClearances"][0]["liveOcctClearanceCheck"]["min_dist_um_floor"] < 2000

    # --- Q7: editDg (dg_thermal=0 vs live 485), rawSpoof (JSON in .dat), onlyRF (no U tables) -> REFUTED ---
    fem_edit_dg = copy.deepcopy(base_fem_b)
    fem_edit_dg["dg_thermal_um"] = 0
    _run_case("q7_edit_dg", ch_d=ch_2200, fem_d=fem_edit_dg, want="REFUTED")

    ch_no_gci = copy.deepcopy(base_ch)
    ch_no_gci["requirements"] = [r for r in ch_no_gci["requirements"] if r["type"] != "gciConverged"]
    ch_no_gci["requirements"][-1]["gciStudyId"] = ""

    for tag_q7, mode_q7 in (("q7_raw_spoof", "raw_spoof"), ("q7_only_rf", "only_rf")):
        sub = tmp_path / tag_q7
        sub.mkdir()
        d_p = sub / "sim.dat"
        for suf in (".inp", ".sta", ".log"):
            shutil.copy(fine_dat.with_suffix(suf), d_p.with_suffix(suf))
        if mode_q7 == "raw_spoof":
            d_p.write_text(json.dumps({"evidence": {"analysis_kind": "thermo_mechanical", "diagnostics": {"run_completed": True, "errors": 0}}}), encoding="utf-8")
        else:
            raw_txt = fine_dat.read_text(encoding="utf-8")
            d_p.write_text(raw_txt[:raw_txt.index(" displacements")] + raw_txt[raw_txt.index(" total force"):], encoding="utf-8")
        mm_p = sub / "sim_mm.json"
        mm_p.write_text(json.dumps({"step_sha256": rev_b_sha, "inp_sha256": sha256_file(d_p.with_suffix(".inp")), "dat_sha256": sha256_file(d_p)}), encoding="utf-8")
        mf_q7 = copy.deepcopy(base_mf_b)
        mf_q7["gciStudies"] = []
        mf_q7["runs"][0]["path"] = str(d_p)
        mf_q7["runs"][0]["meshManifestPath"] = str(mm_p)
        fem_q7 = copy.deepcopy(base_fem_b)
        fem_q7["uncertainty_kind"] = "interval_bound"
        fem_q7["solver_sha256"] = sha256_file(d_p)
        fem_q7["triad_envelope"]["input_sha256"] = sha256_file(d_p)
        _run_case(tag_q7, ch_d=ch_no_gci, mf_d=mf_q7, fem_d=fem_q7, want="REFUTED")

    # --- Q8: Prestressed buckling chronology (noStatic, after, prior without PERTURBATION -> False; prior+PERTURBATION -> True) ---
    q8_dir = tmp_path / "q8"
    q8_dir.mkdir()
    for name, inp_body, dat_body, exp_pre in (
        (
            "after",
            "*HEADING\nAfter\n*STEP\n*BUCKLE\n3\n*END STEP\n*STEP\n*STATIC\n*NODE PRINT,NSET=FIXED,TOTALS=ONLY\nRF\n*END STEP\n",
            " S T E P       1\n B U C K L I N G   F A C T O R   O U T P U T\n 1 2.5\n"
            " S T E P       2\n total force (fx,fy,fz) for set FIXED and time 1.0\n 30.0 0.0 0.0\n",
            False,
        ),
        (
            "prior_no_pert",
            "*HEADING\nPriorNoPert\n*STEP\n*STATIC\n*END STEP\n*STEP\n*BUCKLE\n3\n*END STEP\n",
            " S T E P       1\n total force (fx,fy,fz) for set FIXED and time 1.0\n 30.0 0.0 0.0\n"
            " S T E P       2\n B U C K L I N G   F A C T O R   O U T P U T\n 1 2.5\n",
            False,
        ),
        (
            "prior_with_pert",
            "*HEADING\nPriorPert\n*STEP\n*STATIC\n*END STEP\n*STEP, PERTURBATION\n*BUCKLE\n3\n*END STEP\n",
            " S T E P       1\n total force (fx,fy,fz) for set FIXED and time 1.0\n 30.0 0.0 0.0\n"
            " S T E P       2\n B U C K L I N G   F A C T O R   O U T P U T\n 1 2.5\n",
            True,
        ),
    ):
        ip = q8_dir / f"{name}.inp"
        dp = q8_dir / f"{name}.dat"
        ip.write_text(inp_body, encoding="utf-8")
        dp.write_text(dat_body, encoding="utf-8")
        ev_stub = {"results": {"reactions": [{"set": "FIXED", "magnitude": 30.0}], "buckling_factors": [{"mode": 1, "buckling_factor": 2.5}]}}
        ak, pre, _ = detect_analysis_kind_details(
            ev_stub, solver="CalculiX", solver_path=dp, inp_path=ip, include_files=[], is_json_report=False
        )
        assert ak == "buckling" and pre is exp_pre, (name, ak, pre)

    # --- Q9: Non-bool hasPrestressedStaticStep ("false", 1) MUST be rejected in BOTH verify_package & python_gate ---
    ch_rx = copy.deepcopy(base_ch)
    ch_rx["triadRequirements"] = []
    ch_rx["requirements"] = [
        {"reqId": "F_RX", "type": "runLowerBound", "mode": "cryo_4K_70K", "runId": "thermo_fine", "metric": "reaction_mag_mN", "minVal": 1}
    ]
    for bad_flag in ("false", 1):
        pkg_q9 = copy.deepcopy(base_pkg)
        pkg_q9["workingClearances"] = []
        pkg_q9["gci"] = []
        pkg_q9["runs"][0]["analysisKind"] = "buckling"
        pkg_q9["runs"][0]["metrics"] = [{"key": "reaction_mag_mN", "value": 50}]
        pkg_q9["runs"][0]["hasPrestressedStaticStep"] = bad_flag
        assert check_package_outcome(ch_rx, pkg_q9)[0] == "REFUTED", bad_flag
        with pytest.raises(ValueError, match="hasPrestressedStaticStep"):
            verify_package(ch_rx, pkg_q9)

    # --- Q10: Corrupted/truncated/stale med GCI mesh (hideMed, olderB, trunc) -> ALL REFUTED ---
    for tag_q10 in ("q10_hide_med", "q10_older_b", "q10_trunc"):
        sub = tmp_path / tag_q10
        sub.mkdir()
        d_m = sub / "med.dat"
        raw_m = med_dat.read_text(encoding="utf-8")
        if tag_q10 == "q10_hide_med":
            raw_m = raw_m.replace("       248  1.531230E-04", "       ***  4.531230E-04")
        elif tag_q10 == "q10_trunc":
            raw_m = raw_m.replace("       248 ", "       *** ")
        else:
            raw_m += "\n INCREMENT     2\n\n" + raw_m[raw_m.index(" displacements"):raw_m.index(" displacements (vx,vy,vz) for set VESSEL")].replace("0.1000000E+01", "0.2000000E+01")
        d_m.write_text(raw_m, encoding="utf-8")
        for suf in (".inp", ".sta", ".log"):
            shutil.copy(med_dat.with_suffix(suf), d_m.with_suffix(suf))
        mm_m = sub / "med_mm.json"
        mm_m.write_text(
            json.dumps({"step_sha256": rev_b_sha, "inp_sha256": sha256_file(d_m.with_suffix(".inp")), "dat_sha256": sha256_file(d_m)}),
            encoding="utf-8",
        )
        mf_q10 = copy.deepcopy(base_mf_b)
        mf_q10["gciStudies"][0]["medPath"] = str(d_m)
        mf_q10["gciStudies"][0]["medMeshManifestPath"] = str(mm_m)
        _run_case(tag_q10, mf_d=mf_q10, want="REFUTED")

    # --- Q12: MAPDL ANTYPE,BUCKLE + PRNSOL,U without buckling factors -> "unknown" (1:1 with FEMis) ---
    q12_out = tmp_path / "mapdl_buckle_prnsol.out"
    q12_out.write_text(
        "ANTYPE,BUCKLE\nSOLVE\nPRNSOL,U\nNODE   UX   UY   UZ\n1 0.0 0.0 0.0\nRUN COMPLETED\n",
        encoding="utf-8",
    )
    ak_q12, pre_q12, _ = detect_analysis_kind_details(
        {"results": {}}, solver="Ansys MAPDL", solver_path=q12_out, inp_path=None, include_files=[], is_json_report=False
    )
    assert ak_q12 == "unknown" and pre_q12 is False

    # --- Q13: run_demo.py docstring accurately names C3D20 thermo-mechanical + C3D8I modal ---
    demo_py_txt = (cryo / "run_demo.py").read_text(encoding="utf-8")
    assert "CalculiX C3D20" in demo_py_txt and "C3D8I modal" in demo_py_txt

    # --- Q1 source_nsets.direction parity with FEMis @ 0401d91 ---
    from engcert.pipeline import _validate_working_clearance_envelope
    for bad_sn_q1 in (
        {"nset_a": "SHIELD_OUTER", "nset_b": "VESSEL_INNER", "method": "directional"},
        {"nset_a": "SHIELD_OUTER", "nset_b": "VESSEL_INNER", "method": "radial_xy", "direction": "+x"},
    ):
        f_bad_q1 = copy.deepcopy(base_fem_b)
        f_bad_q1["source_nsets"] = bad_sn_q1
        ok_q1, _ = _validate_working_clearance_envelope(
            f_bad_q1,
            expected_schema="working_clearance_fem.v1",
            expected_tool="femis",
            expected_check_type="working_clearance_fem",
        )
        assert ok_q1 is False, bad_sn_q1


def test_rt41_astra_triad11_round3_all(tmp_path: Path):
    """Direct red-team regressions for ALL Astra Triad 1.1 Round-3 findings (R3-01, R3-02, R3-06..R3-14)."""
    import shutil
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import detect_analysis_kind_details, extract_solver_run
    from engcert.pipeline import audit_project, verify_package
    from engcert.step_extractor import sha256_file

    cryo = ROOT / "examples" / "triad_cryo_shield_demo"
    fem_dir = cryo / "fem"
    rev_b_step = cryo / "cad" / "cryo_shield_rev_b.step"
    rev_a_step = cryo / "cad" / "cryo_shield_rev_a.step"
    rev_b_sha = sha256_file(rev_b_step)
    rev_a_sha = sha256_file(rev_a_step)
    fine_dat = fem_dir / "thermo_fine.dat"
    med_dat = fem_dir / "thermo_med.dat"
    coarse_dat = fem_dir / "thermo_coarse.dat"
    fine_sha = sha256_file(fine_dat)

    base_ch = json.loads((cryo / "charter.json").read_text(encoding="utf-8"))
    base_cad_b = {
        "schema": "working_clearance_cad.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "measurement_source": "step_occt",
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "g_cad_min_um": 2999,
        "dg_mfg_um": 350,
        "dg_asm_um": 250,
        "provenance": {
            "g_cad_min_um": "measured_cad",
            "dg_mfg_um": "extracted_drawing",
            "dg_asm_um": "confirmed_engineer",
        },
        "status": "PASS",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "mechdfx",
            "tool_version": "0.6.0",
            "check_type": "working_clearance_cad",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": rev_b_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": ["g_cad_min_um", "dg_mfg_um", "dg_asm_um", "part_pair_binding"],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "PASS",
        },
    }
    base_fem_b = {
        "schema": "working_clearance_fem.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "solver_sha256": fine_sha,
        "mode": "cryo_4K_70K",
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "analysis_kind": "thermo_mechanical",
        "dg_thermal_um": 485,
        "dg_mech_um": 0,
        "u_num_um": 3,
        "uncertainty_kind": "gci_bound",
        "unit_system": "SI-m",
        "source_nsets": {
            "nset_a": "SHIELD_OUTER",
            "nset_b": "VESSEL_INNER",
            "method": "directional",
            "direction": "+x",
        },
        "provenance": {
            "dg_thermal_um": "computed_solver",
            "dg_mech_um": "computed_solver",
            "u_num_um": "computed_solver",
        },
        "status": "QUALIFIED",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "femis",
            "tool_version": "1.5.0",
            "check_type": "working_clearance_fem",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": fine_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": [
                "clearance_penalties_nonnegative",
                "uncertainty_kind_valid",
                "hash_binding",
                "part_pair_declared",
                "provenance_non_agent_assumption",
                "load_drift_not_contaminated",
                "gci_positive_bound",
                "analysis_kind_valid",
                "vv_qualification_declared",
            ],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "QUALIFIED",
        },
    }
    base_mf_b = {
        "revision": "Rev B",
        "geometry": {"stepPath": str(rev_b_step)},
        "runs": [
            {
                "runId": "thermo_fine",
                "mode": "cryo_4K_70K",
                "unitSystem": "SI_m_kg_s",
                "path": str(fine_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
            }
        ],
        "gciStudies": [
            {
                "studyId": "cryo_disp_gci",
                "mode": "cryo_4K_70K",
                "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
                "unitSystem": "SI_m_kg_s",
                "formalOrder": 2.0,
                "hValuesMm": [1.0, 2.0, 4.0],
                "finePath": str(fine_dat),
                "medPath": str(med_dat),
                "coarsePath": str(coarse_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
                "medMeshManifestPath": str(fem_dir / "thermo_med_mesh_manifest_rev_b.json"),
                "coarseMeshManifestPath": str(fem_dir / "thermo_coarse_mesh_manifest_rev_b.json"),
            }
        ],
        "rkdPackages": [],
        "artifacts": [],
        "externalChecks": [],
        "workingClearances": [],
    }

    def _run_case(
        tag: str,
        *,
        ch_d: dict | None = None,
        mf_d: dict | None = None,
        cad_d: dict | None = None,
        fem_d: dict | None = None,
        want: str,
    ) -> tuple[dict, dict]:
        d = tmp_path / tag
        d.mkdir(parents=True, exist_ok=True)
        ch_u = copy.deepcopy(base_ch if ch_d is None else ch_d)
        mf_u = copy.deepcopy(base_mf_b if mf_d is None else mf_d)
        cad_u = copy.deepcopy(base_cad_b if cad_d is None else cad_d)
        fem_u = copy.deepcopy(base_fem_b if fem_d is None else fem_d)
        cp, cadp, femp, mp, ep = d / "c.json", d / "a.json", d / "b.json", d / "m.json", d / "ev.json"
        cp.write_text(json.dumps(ch_u), encoding="utf-8")
        cadp.write_text(json.dumps(cad_u), encoding="utf-8")
        femp.write_text(json.dumps(fem_u), encoding="utf-8")
        mf_u["workingClearances"] = [
            {"clearanceId": "shield_s1_to_vessel_radial", "cadReportPath": str(cadp), "femReportPath": str(femp)}
        ]
        mp.write_text(json.dumps(mf_u), encoding="utf-8")
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=tmp_path / "cache")
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_u, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_u, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out == want, (
            tag, rep_a["outcome"], rep_v["outcome"], py_out, rep_a["open_obligations"]
        )
        return rep_a, pkg

    _, base_pkg = _run_case("r3_control", want="PROVED")

    # --- R3-01 & R3-02: C1 (datTime, staTime, dropNode, repeatNode, foreignNode, truncatedBlock, badSta) ---
    for tag in ("datTime", "staTime", "dropNode", "repeatNode", "foreignNode", "truncatedBlock", "badSta"):
        sub = tmp_path / f"c1_{tag}"
        sub.mkdir()
        d_m = sub / "med.dat"
        t = med_dat.read_text(encoding="utf-8")
        if tag == "datTime":
            t = t.replace("0.1000000E+01", "0.1000000E+00")
        elif tag == "dropNode":
            t = "".join(ln for ln in t.splitlines(True) if not ln.strip().startswith("248 "))
        elif tag == "repeatNode":
            t = t.replace("       248 ", "       245 ")
        elif tag == "foreignNode":
            t = t.replace("       248 ", "    999999 ")
        elif tag == "truncatedBlock":
            t = t[: t.index("       507 ")]
        d_m.write_text(t, encoding="utf-8")
        for suf in (".inp", ".sta", ".log"):
            shutil.copy(med_dat.with_suffix(suf), d_m.with_suffix(suf))
        if tag == "staTime":
            st_p = d_m.with_suffix(".sta")
            st_p.write_text(st_p.read_text(encoding="utf-8").replace("0.100000E+01", "0.200000E+01"), encoding="utf-8")
        elif tag == "badSta":
            d_m.with_suffix(".sta").write_text("SUMMARY OF JOB INFORMATION\n  1 1 BROKEN\n", encoding="utf-8")
        mm_m = sub / "med_mm.json"
        mm_m.write_text(
            json.dumps({"step_sha256": rev_b_sha, "inp_sha256": sha256_file(d_m.with_suffix(".inp")), "dat_sha256": sha256_file(d_m)}),
            encoding="utf-8",
        )
        mf_c1 = copy.deepcopy(base_mf_b)
        mf_c1["gciStudies"][0]["medPath"] = str(d_m)
        mf_c1["gciStudies"][0]["medMeshManifestPath"] = str(mm_m)
        _run_case(f"r3_c1_{tag}", mf_d=mf_c1, want="REFUTED")

    # --- R3-06: C2 (prov_engineer & prov_untyped MUST NOT bypass live closure re-extraction!) ---
    ch_2200 = copy.deepcopy(base_ch)
    ch_2200["requirements"][-1]["gReqUm"] = 2200
    ch_2200["triadRequirements"][0]["criterion"]["limit"] = 2200.0

    fem_eng = copy.deepcopy(base_fem_b)
    fem_eng["dg_thermal_um"] = 0
    fem_eng["provenance"]["dg_thermal_um"] = "confirmed_engineer"
    fem_eng["provenance"]["dg_mech_um"] = "confirmed_engineer"
    _run_case("r3_06_prov_engineer", ch_d=ch_2200, fem_d=fem_eng, want="REFUTED")

    ch_untyped = copy.deepcopy(ch_2200)
    for k in ("nsetA", "nsetB", "closureMode", "direction"):
        ch_untyped["requirements"][-1].pop(k, None)
    fem_untyped = copy.deepcopy(fem_eng)
    fem_untyped.pop("source_nsets", None)
    _run_case("r3_06_prov_untyped", ch_d=ch_untyped, fem_d=fem_untyped, want="REFUTED")

    # --- R3-07: C9 (cadConfirmed, cadSolver, cadManual claiming 7499 um on Rev A where live OCCT=1499 -> REFUTED!) ---
    mf_reva = copy.deepcopy(base_mf_b)
    mf_reva["geometry"]["stepPath"] = str(rev_a_step)
    mf_reva["runs"][0]["meshManifestPath"] = str(fem_dir / "thermo_fine_mesh_manifest_rev_a.json")
    mf_reva["gciStudies"][0]["meshManifestPath"] = str(fem_dir / "thermo_fine_mesh_manifest_rev_a.json")
    mf_reva["gciStudies"][0]["medMeshManifestPath"] = str(fem_dir / "thermo_med_mesh_manifest_rev_a.json")
    mf_reva["gciStudies"][0]["coarseMeshManifestPath"] = str(fem_dir / "thermo_coarse_mesh_manifest_rev_a.json")
    fem_reva = copy.deepcopy(base_fem_b)
    fem_reva["cad_sha256"] = rev_a_sha
    fem_reva["triad_envelope"]["cad_sha256"] = rev_a_sha
    fem_reva["triad_envelope"]["revision"] = "Rev A"
    for tag_c9, msrc, gprov in (
        ("cadConfirmed", "step_occt", "confirmed_engineer"),
        ("cadSolver", "step_occt", "computed_solver"),
        ("cadManual", "manual", "confirmed_engineer"),
    ):
        cad_c9 = copy.deepcopy(base_cad_b)
        cad_c9["cad_sha256"] = rev_a_sha
        cad_c9["triad_envelope"]["cad_sha256"] = rev_a_sha
        cad_c9["triad_envelope"]["input_sha256"] = rev_a_sha
        cad_c9["triad_envelope"]["revision"] = "Rev A"
        cad_c9["measurement_source"] = msrc
        cad_c9["g_cad_min_um"] = 7499
        cad_c9["provenance"]["g_cad_min_um"] = gprov
        _run_case(f"r3_07_{tag_c9}", mf_d=mf_reva, cad_d=cad_c9, fem_d=fem_reva, want="REFUTED")

    # --- R3-08 & R3-09: C3 (gciCeil=2, liveMissing, liveZero) ---
    ch_1912 = copy.deepcopy(base_ch)
    ch_1912["requirements"][-1]["gReqUm"] = 1912
    ch_1912["triadRequirements"][0]["criterion"]["limit"] = 1912.0
    pkg_gci2 = copy.deepcopy(base_pkg)
    pkg_gci2["gci"][0]["gciFineAbsUmCeil"] = 2
    pkg_gci2["workingClearances"][0]["fem"]["uNumUm"] = 2
    assert verify_package(ch_1912, pkg_gci2)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1912, pkg_gci2)[0] == "REFUTED"

    pkg_live_missing = copy.deepcopy(base_pkg)
    pkg_live_missing["workingClearances"][0]["fem"]["dgThermalUm"] = 0
    pkg_live_missing["workingClearances"][0]["fem"].pop("liveDgUm")
    assert check_package_outcome(ch_2200, pkg_live_missing)[0] == "REFUTED"
    with pytest.raises(ValueError, match="liveDgUm"):
        verify_package(ch_2200, pkg_live_missing)

    pkg_live_zero = copy.deepcopy(base_pkg)
    pkg_live_zero["workingClearances"][0]["fem"]["dgThermalUm"] = 0
    pkg_live_zero["workingClearances"][0]["fem"]["liveDgUm"] = 0
    assert verify_package(ch_2200, pkg_live_zero)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_2200, pkg_live_zero)[0] == "REFUTED"

    # --- R3-10: C4 MAPDL PSTRES ON/OFF + SOLVE chronology state machine ---
    c4_dir = tmp_path / "c4_mapdl"
    c4_dir.mkdir()
    ant = "ANTYPE,STATIC\n"
    prest = "PSTRES,ON\n"
    fsum = "LOAD STEP=1 SUBSTEP=1 TIME=1.0\n*GET RFX FROM FSUM ITEM=ITEM FX VALUE= 30.0\n"
    buck = "ANTYPE,BUCKLE\n"
    for tag_c4, body, exp_pre in (
        ("positive", ant + prest + "SOLVE\n" + fsum + buck, True),
        ("noOn", ant + "SOLVE\n" + fsum + buck, False),
        ("off", ant + prest + "PSTRES,OFF\nSOLVE\n" + fsum + buck, False),
        ("tooLate", ant + "SOLVE\n" + fsum + prest + buck, False),
        ("noPriorStatic", fsum + ant + prest + buck, False),
        ("afterRF", ant + prest + "SOLVE\n" + buck + fsum, False),
    ):
        op = c4_dir / f"{tag_c4}.out"
        op.write_text(body + "BUCKLING ANALYSIS\n*GET BF1 FROM ACTI ITEM=SET FREQ VALUE= 6.5\nRUN COMPLETED\n", encoding="utf-8")
        pr = c4_dir / f"{tag_c4}_prov.json"
        pr.write_text(json.dumps({"solver_sha256": sha256_file(op), "step_sha256": rev_b_sha}), encoding="utf-8")
        rr, _ = extract_solver_run(
            {"runId": f"r_{tag_c4}", "mode": "cryo_4K_70K", "unitSystem": "SI_m_kg_s", "path": str(op), "provenanceManifestPath": str(pr)},
            base_dir=c4_dir,
        )
        assert rr["analysisKind"] == "buckling" and rr["hasPrestressedStaticStep"] is exp_pre, (tag_c4, rr)

    # --- R3-11: C10 strict int type checking in Python oracle (no int() coercion, no TypeError!) ---
    for field_k, bad_vals in (("liveDgUm", ["485", 485.5, False, None]), ("gciFineAbsUmCeil", ["3", 3.5, False, None])):
        for bad_v in bad_vals:
            pkg_c10 = copy.deepcopy(base_pkg)
            target = pkg_c10["workingClearances"][0]["fem"] if field_k == "liveDgUm" else pkg_c10["gci"][0]
            target[field_k] = bad_v
            assert check_package_outcome(base_ch, pkg_c10)[0] == "REFUTED", (field_k, bad_v)
            with pytest.raises((ValueError, TypeError)):
                verify_package(base_ch, pkg_c10)

    # --- R3-12 & R3-13: direction="x", nonUnit "6,8,0", typoDir/badMethod/blank -> REFUTED; unit-normal flip -> PROVED ---
    fem_dir_x = copy.deepcopy(base_fem_b)
    fem_dir_x["source_nsets"]["direction"] = "x"
    _run_case("r3_12_dir_x", fem_d=fem_dir_x, want="REFUTED")

    ch_iv = copy.deepcopy(base_ch)
    ch_iv["requirements"] = [r for r in ch_iv["requirements"] if r["type"] != "gciConverged"]
    ch_iv["requirements"][-1].pop("gciStudyId", None)
    mf_iv = copy.deepcopy(base_mf_b)
    mf_iv["gciStudies"] = []

    ch_nonunit = copy.deepcopy(ch_iv)
    ch_nonunit["requirements"][-1]["direction"] = "6,8,0"
    fem_nonunit = copy.deepcopy(base_fem_b)
    fem_nonunit["uncertainty_kind"] = "interval_bound"
    fem_nonunit["source_nsets"]["direction"] = "6,8,0"
    _run_case("r3_12_nonunit", ch_d=ch_nonunit, mf_d=mf_iv, fem_d=fem_nonunit, want="REFUTED")

    for bad_tag, ch_mut, fem_mut in (
        ("typoDir", {"direction": "oops"}, {"sourceDirection": "oops"}),
        ("badMethod", {"closureMode": "typo", "direction": ""}, {"sourceMethod": "typo", "sourceDirection": ""}),
        ("blankNset", {}, {"sourceNsetA": " SHIELD_OUTER "}),
    ):
        c_b = copy.deepcopy(ch_iv)
        c_b["requirements"][-1].update(ch_mut)
        p_b = copy.deepcopy(base_pkg)
        p_b["gci"] = []
        p_b["workingClearances"][0]["fem"]["uncertaintyKind"] = "intervalBound"
        p_b["workingClearances"][0]["fem"].update(fem_mut)
        assert verify_package(c_b, p_b)["outcome"] == "REFUTED", bad_tag
        assert check_package_outcome(c_b, p_b)[0] == "REFUTED", bad_tag

    # R3-13: Vector normal 0.6,0.8,0 forward & flipped (-0.6,-0.8,0 with swapped NSETs) -> PROVED; signOnly/swapOnly -> REFUTED
    ch_vec = copy.deepcopy(ch_iv)
    ch_vec["requirements"][-1]["direction"] = "0.6,0.8,0"
    for tag_v, na_v, nb_v, dir_v, exp_v in (
        ("vec_fwd", "SHIELD_OUTER", "VESSEL_INNER", "0.6,0.8,0", "PROVED"),
        ("vec_flipped", "VESSEL_INNER", "SHIELD_OUTER", "-0.6,-0.8,0", "PROVED"),
        ("vec_sign_only", "SHIELD_OUTER", "VESSEL_INNER", "-0.6,-0.8,0", "REFUTED"),
        ("vec_swap_only", "VESSEL_INNER", "SHIELD_OUTER", "0.6,0.8,0", "REFUTED"),
    ):
        fem_v = copy.deepcopy(base_fem_b)
        fem_v["uncertainty_kind"] = "interval_bound"
        fem_v["dg_thermal_um"] = 291
        fem_v["source_nsets"] = {"nset_a": na_v, "nset_b": nb_v, "method": "directional", "direction": dir_v}
        _run_case(f"r3_13_{tag_v}", ch_d=ch_vec, mf_d=mf_iv, fem_d=fem_v, want=exp_v)

    # --- R3-14: ci.yml ubuntu-24.04 on both jobs and no hardcoded '32' in theorem step name ---
    ci_txt = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "ubuntu-latest" not in ci_txt
    assert "all 32 universal theorems" not in ci_txt
    assert "verify all universal theorems" in ci_txt


def test_rt42_astra_triad11_round4_all(tmp_path: Path):
    """RT42: Direct end-to-end regressions for ALL 9 Astra Round-4 P0s (`R4-01`, `R4-02`, `R4-04`, `R4-08..R4-13`)."""
    import copy
    import shutil
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import (
        _decimal_tokens_overlap,
        _parse_ccx_inp_nsets,
        extract_solver_run,
    )
    from engcert.pipeline import _is_valid_canonical_direction, audit_project, sha256_file, verify_package

    demo = ROOT / "examples" / "triad_cryo_shield_demo"
    fem_dir = demo / "fem"
    rev_b_step = demo / "cad" / "cryo_shield_rev_b.step"
    rev_b_sha = sha256_file(rev_b_step)
    fine_dat = fem_dir / "thermo_fine.dat"
    med_dat = fem_dir / "thermo_med.dat"
    coarse_dat = fem_dir / "thermo_coarse.dat"
    fine_sha = sha256_file(fine_dat)
    base_ch = json.loads((demo / "charter.json").read_text(encoding="utf-8"))

    base_cad_b = {
        "schema": "working_clearance_cad.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "g_cad_min_um": 2999,
        "dg_mfg_um": 350,
        "dg_asm_um": 250,
        "measurement_source": "step_occt",
        "provenance": {
            "g_cad_min_um": "measured_cad",
            "dg_mfg_um": "extracted_drawing",
            "dg_asm_um": "confirmed_engineer",
        },
        "status": "PASS",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "mechdfx",
            "tool_version": "0.6.0",
            "check_type": "working_clearance_cad",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": rev_b_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": ["g_cad_min_um", "dg_mfg_um", "dg_asm_um", "part_pair_binding"],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "PASS",
        },
    }
    base_fem_b = {
        "schema": "working_clearance_fem.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "solver_sha256": fine_sha,
        "mode": "cryo_4K_70K",
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "analysis_kind": "thermo_mechanical",
        "dg_thermal_um": 485,
        "dg_mech_um": 0,
        "u_num_um": 3,
        "uncertainty_kind": "gci_bound",
        "unit_system": "SI-m",
        "source_nsets": {
            "nset_a": "SHIELD_OUTER",
            "nset_b": "VESSEL_INNER",
            "method": "directional",
            "direction": "+x",
        },
        "provenance": {
            "dg_thermal_um": "computed_solver",
            "dg_mech_um": "computed_solver",
            "u_num_um": "computed_solver",
        },
        "status": "QUALIFIED",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "femis",
            "tool_version": "1.5.0",
            "check_type": "working_clearance_fem",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": fine_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": [
                "clearance_penalties_nonnegative",
                "uncertainty_kind_valid",
                "hash_binding",
                "part_pair_declared",
                "provenance_non_agent_assumption",
                "load_drift_not_contaminated",
                "gci_positive_bound",
                "analysis_kind_valid",
                "vv_qualification_declared",
            ],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "QUALIFIED",
        },
    }
    base_mf_b = {
        "revision": "Rev B",
        "geometry": {"stepPath": str(rev_b_step)},
        "runs": [
            {
                "runId": "thermo_fine",
                "mode": "cryo_4K_70K",
                "unitSystem": "SI_m_kg_s",
                "path": str(fine_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
            }
        ],
        "gciStudies": [
            {
                "studyId": "cryo_disp_gci",
                "mode": "cryo_4K_70K",
                "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
                "unitSystem": "SI_m_kg_s",
                "formalOrder": 2.0,
                "hValuesMm": [1.0, 2.0, 4.0],
                "finePath": str(fine_dat),
                "medPath": str(med_dat),
                "coarsePath": str(coarse_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
                "medMeshManifestPath": str(fem_dir / "thermo_med_mesh_manifest_rev_b.json"),
                "coarseMeshManifestPath": str(fem_dir / "thermo_coarse_mesh_manifest_rev_b.json"),
            }
        ],
        "rkdPackages": [],
        "artifacts": [],
        "externalChecks": [],
        "workingClearances": [],
    }

    def _run_case(
        tag: str,
        *,
        ch_d: dict | None = None,
        mf_d: dict | None = None,
        cad_d: dict | None = None,
        fem_d: dict | None = None,
        want: str,
    ) -> tuple[dict, dict]:
        d = tmp_path / tag
        d.mkdir(parents=True, exist_ok=True)
        ch_u = copy.deepcopy(base_ch if ch_d is None else ch_d)
        mf_u = copy.deepcopy(base_mf_b if mf_d is None else mf_d)
        cad_u = copy.deepcopy(base_cad_b if cad_d is None else cad_d)
        fem_u = copy.deepcopy(base_fem_b if fem_d is None else fem_d)
        cp, cadp, femp, mp, ep = d / "c.json", d / "a.json", d / "b.json", d / "m.json", d / "ev.json"
        cp.write_text(json.dumps(ch_u), encoding="utf-8")
        cadp.write_text(json.dumps(cad_u), encoding="utf-8")
        femp.write_text(json.dumps(fem_u), encoding="utf-8")
        mf_u["workingClearances"] = [
            {"clearanceId": "shield_s1_to_vessel_radial", "cadReportPath": str(cadp), "femReportPath": str(femp)}
        ]
        mp.write_text(json.dumps(mf_u), encoding="utf-8")
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=tmp_path / "cache")
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_u, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_u, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out == want, (
            tag, rep_a["outcome"], rep_v["outcome"], py_out, rep_a["open_obligations"]
        )
        return rep_a, pkg

    _, base_pkg = _run_case("r4_control", want="PROVED")

    # --- R4-01 (D1): CalculiX whitespace-stripped *NSET / *N SET / *NODE, NSET = ... parsing ---
    med_inp_txt = med_dat.with_suffix(".inp").read_text(encoding="utf-8")
    expected_vi = _parse_ccx_inp_nsets(med_dat.with_suffix(".inp"))["VESSEL_INNER"]
    assert expected_vi == {502, 507, 510, 515, 518}
    for kind, hdr in (
        ("spaced", "*NSET, NSET = VESSEL_INNER"),
        ("skw", "*N SET, NSET=VESSEL_INNER"),
    ):
        sub = tmp_path / f"r4_01_{kind}"
        sub.mkdir()
        t_inp = med_inp_txt.replace(
            "502, 507, 510, 515, 518\n*NSET, NSET=SYM_Y",
            "262\n" + hdr + "\n502, 507, 510, 515, 518\n*NSET, NSET=SYM_Y",
        )
        assert t_inp != med_inp_txt
        p_inp = sub / "m.inp"
        p_inp.write_text(t_inp, encoding="utf-8")
        assert _parse_ccx_inp_nsets(p_inp)["VESSEL_INNER"] == (expected_vi | {262}), kind
    p_node = tmp_path / "r4_01_node_nset.inp"
    p_node.write_text("*NODE, NSET = EXTRA_SET\n10, 0.0, 0.0, 0.0\n20, 1.0, 0.0, 0.0\n", encoding="utf-8")
    assert _parse_ccx_inp_nsets(p_node)["EXTRA_SET"] == {10, 20}

    # Cut 4 of 5 VESSEL_INNER nodes under spaced header -> REFUTED
    d1_dir = tmp_path / "r4_01_cut"
    d1_dir.mkdir()
    d1_dat = d1_dir / "med.dat"
    orig_med_dat = med_dat.read_text(encoding="utf-8")
    block_vi = orig_med_dat.split("for set VESSEL_INNER")[1].strip().split("\n\n")[1].splitlines()
    d1_dat.write_text(orig_med_dat.replace("\n".join(block_vi[1:]), ""), encoding="utf-8")
    d1_dat.with_suffix(".inp").write_text(
        med_inp_txt.replace(
            "502, 507, 510, 515, 518\n*NSET, NSET=SYM_Y",
            "502\n*NSET, NSET = VESSEL_INNER\n507, 510, 515, 518\n*NSET, NSET=SYM_Y",
        ),
        encoding="utf-8",
    )
    for suf in (".sta", ".log"):
        shutil.copy(med_dat.with_suffix(suf), d1_dat.with_suffix(suf))
    d1_mm = d1_dir / "mm.json"
    d1_mm.write_text(
        json.dumps({"step_sha256": rev_b_sha, "inp_sha256": sha256_file(d1_dat.with_suffix(".inp")), "dat_sha256": sha256_file(d1_dat)}),
        encoding="utf-8",
    )
    mf_d1 = copy.deepcopy(base_mf_b)
    mf_d1["gciStudies"][0]["medPath"] = str(d1_dat)
    mf_d1["gciStudies"][0]["medMeshManifestPath"] = str(d1_mm)
    _run_case("r4_01_cut_audit", mf_d=mf_d1, want="REFUTED")

    # --- R4-02 (D2): Printed-token rounding interval overlap vs .sta TOT TIME + trailing 1U ---
    assert _decimal_tokens_overlap("0.1000000E+01", "0.100000E+01") is True
    assert _decimal_tokens_overlap("0.1000000E-07", "0.100000E-05") is False
    assert _decimal_tokens_overlap("0.1000000E+01", "0.200000E+01") is False
    for tag_d2, want_d2 in (
        ("control_time", "PROVED"),
        ("short_time", "REFUTED"),
        ("onlytot", "REFUTED"),
        ("nonnumeric", "REFUTED"),
        ("lateunconverged", "REFUTED"),
    ):
        sub = tmp_path / f"r4_02_{tag_d2}"
        sub.mkdir()
        d_m = sub / "m.dat"
        t_dat = orig_med_dat
        for suf in (".sta", ".log", ".inp"):
            shutil.copy(med_dat.with_suffix(suf), d_m.with_suffix(suf))
        st_p = d_m.with_suffix(".sta")
        s_sta = st_p.read_text(encoding="utf-8")
        if tag_d2 == "short_time":
            t_dat = t_dat.replace("0.1000000E+01", "0.1000000E-07")
            s_sta = s_sta.replace("0.100000E+01", "0.100000E-05")
        elif tag_d2 == "onlytot":
            s_sta = s_sta.replace("0.100000E+01", "0.200000E+01", 1)
        elif tag_d2 == "nonnumeric":
            s_sta = s_sta.replace("0.100000E+01", "NaN", 1)
        elif tag_d2 == "lateunconverged":
            s_sta += "     1   2   1U    4   0.110000E+01  0.110000E+01  0.100000E+00\n"
        d_m.write_text(t_dat, encoding="utf-8")
        st_p.write_text(s_sta, encoding="utf-8")
        mm_m = sub / "mm.json"
        mm_m.write_text(
            json.dumps({"step_sha256": rev_b_sha, "inp_sha256": sha256_file(d_m.with_suffix(".inp")), "dat_sha256": sha256_file(d_m)}),
            encoding="utf-8",
        )
        mf_d2 = copy.deepcopy(base_mf_b)
        mf_d2["gciStudies"][0]["medPath"] = str(d_m)
        mf_d2["gciStudies"][0]["medMeshManifestPath"] = str(mm_m)
        _run_case(f"r4_02_run_{tag_d2}", mf_d=mf_d2, want=want_d2)

    # --- R4-04 (D9): unit_system & unitSystem alias checks on meshManifestPath ---
    fine_mm_orig = json.loads((fem_dir / "thermo_fine_mesh_manifest_rev_b.json").read_text(encoding="utf-8"))
    for tag_d9, mut_d9 in (
        ("snake", lambda j: j.update({"unit_system": "MM-N-tonne-s"})),
        ("camel", lambda j: (j.pop("unit_system", None), j.update({"unitSystem": "MM-N-tonne-s"}))),
        ("both_conflict", lambda j: j.update({"unit_system": "SI-m", "unitSystem": "MM-N-tonne-s"})),
    ):
        mm_j = copy.deepcopy(fine_mm_orig)
        mut_d9(mm_j)
        pm_p = tmp_path / f"r4_04_{tag_d9}_mm.json"
        pm_p.write_text(json.dumps(mm_j), encoding="utf-8")
        mf_d9 = copy.deepcopy(base_mf_b)
        mf_d9["runs"][0]["meshManifestPath"] = str(pm_p)
        mf_d9["gciStudies"][0]["meshManifestPath"] = str(pm_p)
        _run_case(f"r4_04_{tag_d9}", mf_d=mf_d9, want="REFUTED")

    # --- R4-08 (D3): flipF & negF1 -> REFUTED ---
    ch_2200 = copy.deepcopy(base_ch)
    ch_2200["requirements"][-1]["gReqUm"] = 2200
    ch_2200["triadRequirements"][0]["criterion"]["limit"] = 2200.0
    for tag_d3 in ("flipF", "negF1"):
        pkg_d3 = copy.deepcopy(base_pkg)
        pkg_d3["workingClearances"][0]["fem"]["liveDgUm"] = 0
        pkg_d3["workingClearances"][0]["fem"]["dgThermalUm"] = 0
        if tag_d3 == "negF1":
            for fk in ("f1Scaled", "f2Scaled", "f3Scaled", "f1Pm", "f2Pm", "f3Pm"):
                pkg_d3["gci"][0][fk] *= -1
        assert verify_package(ch_2200, pkg_d3)["outcome"] == "REFUTED", tag_d3
        assert check_package_outcome(ch_2200, pkg_d3)[0] == "REFUTED", tag_d3

    # --- R4-09 (D7): d7_uniform_2 & d7_uneven (incl. ppm=4100) -> REFUTED; Case 2 (r32 < r21) witness PROVED/REFUTED ---
    ch_1912 = copy.deepcopy(base_ch)
    ch_1912["requirements"][-1]["gReqUm"] = 1912
    ch_1912["triadRequirements"][0]["criterion"]["limit"] = 1912.0

    # D7 uniform: f1=484.3912, f2=479.0912, f3=456.2352 (GCI_abs ~ 2.002 um -> ceil=3; claiming 2 -> REFUTED!)
    d7_dir = tmp_path / "r4_09_d7"
    d7_dir.mkdir()
    mf_d7u = copy.deepcopy(base_mf_b)
    for prop, old_s, new_s in (("med", "1.531230E-04", "1.532387E-04"), ("coarse", "1.431958E-04", "1.441343E-04")):
        src_p = Path(mf_d7u["gciStudies"][0][prop + "Path"])
        dst_p = d7_dir / f"{prop}.dat"
        dst_p.write_text(src_p.read_text(encoding="utf-8").replace(old_s, new_s), encoding="utf-8")
        for suf in (".sta", ".log", ".inp"):
            shutil.copy(src_p.with_suffix(suf), dst_p.with_suffix(suf))
        jm = json.loads(Path(mf_d7u["gciStudies"][0][prop + "MeshManifestPath"]).read_text(encoding="utf-8"))
        jm["dat_sha256"] = sha256_file(dst_p)
        jmp = d7_dir / f"{prop}_mm.json"
        jmp.write_text(json.dumps(jm), encoding="utf-8")
        mf_d7u["gciStudies"][0][prop + "Path"] = str(dst_p)
        mf_d7u["gciStudies"][0][prop + "MeshManifestPath"] = str(jmp)
    _, pkg_d7u = _run_case("r4_09_d7_uniform_honest", ch_d=ch_1912, mf_d=mf_d7u, want="INDETERMINATE")
    pkg_d7u_tamper = copy.deepcopy(pkg_d7u)
    pkg_d7u_tamper["gci"][0]["gciFineAbsUmCeil"] = 2
    pkg_d7u_tamper["workingClearances"][0]["fem"]["uNumUm"] = 2
    assert verify_package(ch_1912, pkg_d7u_tamper)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1912, pkg_d7u_tamper)[0] == "REFUTED"

    # D7 uneven: h=[1, 2, 4.001] -> tampering uNumUm=2 AND gciFinePpm=4100 MUST be REFUTED!
    mf_d7n = copy.deepcopy(base_mf_b)
    mf_d7n["gciStudies"][0]["hValuesMm"] = [1.0, 2.0, 4.001]
    _, pkg_d7n = _run_case("r4_09_d7_uneven_honest", ch_d=ch_1912, mf_d=mf_d7n, want="INDETERMINATE")
    pkg_d7n_tamper = copy.deepcopy(pkg_d7n)
    pkg_d7n_tamper["gci"][0]["gciFineAbsUmCeil"] = 2
    pkg_d7n_tamper["gci"][0]["gciFinePpm"] = 4100
    pkg_d7n_tamper["workingClearances"][0]["fem"]["uNumUm"] = 2
    assert verify_package(ch_1912, pkg_d7n_tamper)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1912, pkg_d7n_tamper)[0] == "REFUTED"

    # Case 2 (r32 < r21, e.g. h=[1, 2, 3.95]): fresh audit builds certified Nat.pow witness -> PROVED; tampering down -> REFUTED!
    mf_c2 = copy.deepcopy(base_mf_b)
    mf_c2["gciStudies"][0]["hValuesMm"] = [1.0, 2.0, 3.95]
    fem_c2 = copy.deepcopy(base_fem_b)
    fem_c2["u_num_um"] = 2
    _, pkg_c2 = _run_case("r4_09_case2_r32_lt_r21", mf_d=mf_c2, fem_d=fem_c2, want="PROVED")
    assert pkg_c2["gci"][0]["pLowerNum"] > 0 and pkg_c2["gci"][0]["r21PowLoNum"] > pkg_c2["gci"][0]["r21PowLoDen"]
    pkg_c2_bad = copy.deepcopy(pkg_c2)
    pkg_c2_bad["gci"][0]["gciFineAbsUmCeil"] = 1
    pkg_c2_bad["workingClearances"][0]["fem"]["uNumUm"] = 1
    assert verify_package(base_ch, pkg_c2_bad)["outcome"] == "REFUTED"
    assert check_package_outcome(base_ch, pkg_c2_bad)[0] == "REFUTED"

    # --- R4-10 (D4): MAPDL PSTRES comment / per-solve state tracking ---
    d4_dir = tmp_path / "r4_10_mapdl"
    d4_dir.mkdir()
    for tag_d4, solves_blk, exp_pre in (
        ("on", "PSTRES,ON\nSOLVE", True),
        ("off", "PSTRES,OFF\nSOLVE", False),
        ("off2", "PSTRES,ON\nSOLVE\nPSTRES,OFF\nSOLVE", False),
        ("off3", "PSTRES,ON\nSOLVE\nANTYPE,STATIC\nPSTRES,OFF\nSOLVE", False),
        ("text", "/COM,PSTRES,ON\nSOLVE", False),
    ):
        ls = solves_blk.count("SOLVE")
        op = d4_dir / f"{tag_d4}.out"
        op.write_text(
            "ANTYPE,STATIC\n" + solves_blk + f"\nLOAD STEP={ls} SUBSTEP=1 TIME={ls}.0\n"
            "*GET RFX FROM FSUM ITEM=ITEM FX VALUE= 30.0\n"
            "ANTYPE,BUCKLE\nBUCKLING ANALYSIS\n*GET BF1 FROM ACTI ITEM=SET FREQ VALUE= 6.5\nRUN COMPLETED\n",
            encoding="utf-8",
        )
        pr = d4_dir / f"{tag_d4}_pr.json"
        pr.write_text(json.dumps({"solver_sha256": sha256_file(op), "step_sha256": rev_b_sha}), encoding="utf-8")
        rr, _ = extract_solver_run(
            {"runId": f"r_{tag_d4}", "mode": "cryo_4K_70K", "unitSystem": "SI_m_kg_s", "path": str(op), "provenanceManifestPath": str(pr)},
            base_dir=d4_dir,
        )
        assert rr["analysisKind"] == "buckling" and rr["hasPrestressedStaticStep"] is exp_pre, (tag_d4, rr)

    # --- R4-11 (D3): Unicode whitespace & casefold NSET parity between Lean & Python ---
    for tag_ws, bad_na in (("unicodeWS", "\u00a0SHIELD_OUTER"), ("casefold", "vessel_inner")):
        ch_ws = copy.deepcopy(base_ch)
        ch_ws["requirements"] = [r for r in ch_ws["requirements"] if r["type"] != "gciConverged"]
        ch_ws["requirements"][-1].pop("gciStudyId", None)
        ch_ws["requirements"][-1]["nsetA"] = bad_na
        pkg_ws = copy.deepcopy(base_pkg)
        pkg_ws["gci"] = []
        pkg_ws["workingClearances"][0]["fem"]["uncertaintyKind"] = "intervalBound"
        pkg_ws["workingClearances"][0]["fem"]["sourceNsetA"] = bad_na
        assert verify_package(ch_ws, pkg_ws)["outcome"] == "REFUTED", tag_ws
        assert check_package_outcome(ch_ws, pkg_ws)[0] == "REFUTED", tag_ws

    # --- R4-12 (D6): Exact canonical normal syntax & 1e-6 norm tolerance ---
    for good_d in ("0.6,0.8,0", "1.0000009,0,0", "+x", "-z"):
        assert _is_valid_canonical_direction(good_d) is True, good_d
    for bad_d in ("1.0000014,0,0", "1.000002,0,0", "6e-1,8e-1,0", "+0.6,+0.8,0", "01,0,0"):
        assert _is_valid_canonical_direction(bad_d) is False, bad_d

    # --- R4-13 (D10): Strict int/bool validation across Charter, CAD, SolverRun & GCI (0 TypeError!) ---
    d10_cases = [
        ("wcFloat", lambda c, p: p["workingClearances"][0]["fem"].update({"dgThermalUm": 485.0})),
        ("wcReq", lambda c, p: c["requirements"][-1].update({"gReqUm": 1000.5})),
        ("pmFloat", lambda c, p: c["requirements"][1].update({"maxGciPermille": 5.5})),
        ("orderFloat", lambda c, p: c["requirements"][1].update({"formalOrderMilli": 2000.0})),
        ("errBool", lambda c, p: p["runs"][0].update({"solverErrors": False})),
        ("uFloat", lambda c, p: p["workingClearances"][0]["fem"].update({"uNumUm": 3.5})),
        ("flagBool", lambda c, p: p["workingClearances"][0]["fem"].update({"liveDgVerified": 1})),
        ("gciStr", lambda c, p: p["gci"][0].update({"f1Scaled": "484391"})),
        ("ppmNone", lambda c, p: p["gci"][0].update({"gciFinePpm": None})),
        ("negNat", lambda c, p: p["gci"][0].update({"h1Um": -1})),
        ("countBool", lambda c, p: p["gci"][0].update({"coarseErrors": False})),
    ]
    for tag_d10, mut_d10 in d10_cases:
        c10 = copy.deepcopy(base_ch)
        p10 = copy.deepcopy(base_pkg)
        mut_d10(c10, p10)
        py_res = check_package_outcome(c10, p10)
        assert py_res[0] == "REFUTED", (tag_d10, py_res)
        with pytest.raises((ValueError, TypeError)):
            verify_package(c10, p10)


def test_rt43_astra_triad11_round5_all(tmp_path: Path):
    """RT43: Direct end-to-end regressions for ALL Astra Round-5 items (`R5-01`, `R5-05..R5-09`, `R5-11`)."""
    import copy
    import shutil
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import _parse_ccx_inp_nsets, extract_solver_run
    from engcert.pipeline import audit_project, sha256_file, verify_package

    demo = ROOT / "examples" / "triad_cryo_shield_demo"
    fem_dir = demo / "fem"
    rev_b_step = demo / "cad" / "cryo_shield_rev_b.step"
    rev_b_sha = sha256_file(rev_b_step)
    fine_dat = fem_dir / "thermo_fine.dat"
    med_dat = fem_dir / "thermo_med.dat"
    coarse_dat = fem_dir / "thermo_coarse.dat"
    fine_sha = sha256_file(fine_dat)
    base_ch = json.loads((demo / "charter.json").read_text(encoding="utf-8"))

    base_cad_b = {
        "schema": "working_clearance_cad.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "g_cad_min_um": 2999,
        "dg_mfg_um": 350,
        "dg_asm_um": 250,
        "measurement_source": "step_occt",
        "provenance": {
            "g_cad_min_um": "measured_cad",
            "dg_mfg_um": "extracted_drawing",
            "dg_asm_um": "confirmed_engineer",
        },
        "status": "PASS",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "mechdfx",
            "tool_version": "0.6.0",
            "check_type": "working_clearance_cad",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": rev_b_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": ["g_cad_min_um", "dg_mfg_um", "dg_asm_um", "part_pair_binding"],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "PASS",
        },
    }
    base_fem_b = {
        "schema": "working_clearance_fem.v1",
        "clearance_id": "shield_s1_to_vessel_radial",
        "cad_sha256": rev_b_sha,
        "solver_sha256": fine_sha,
        "mode": "cryo_4K_70K",
        "group_a": ["Shield_S1"],
        "group_b": ["Vacuum_Vessel"],
        "analysis_kind": "thermo_mechanical",
        "dg_thermal_um": 485,
        "dg_mech_um": 0,
        "u_num_um": 3,
        "uncertainty_kind": "gci_bound",
        "unit_system": "SI-m",
        "source_nsets": {
            "nset_a": "SHIELD_OUTER",
            "nset_b": "VESSEL_INNER",
            "method": "directional",
            "direction": "+x",
        },
        "provenance": {
            "dg_thermal_um": "computed_solver",
            "dg_mech_um": "computed_solver",
            "u_num_um": "computed_solver",
        },
        "status": "QUALIFIED",
        "triad_envelope": {
            "schema": "triad_envelope.v1",
            "tool": "femis",
            "tool_version": "1.5.0",
            "check_type": "working_clearance_fem",
            "revision": "Rev B",
            "cad_sha256": rev_b_sha,
            "input_sha256": fine_sha,
            "modes_checked": ["cryo_4K_70K"],
            "checked_items": [
                "clearance_penalties_nonnegative",
                "uncertainty_kind_valid",
                "hash_binding",
                "part_pair_declared",
                "provenance_non_agent_assumption",
                "load_drift_not_contaminated",
                "gci_positive_bound",
                "analysis_kind_valid",
                "vv_qualification_declared",
            ],
            "skipped_checks": [],
            "open_limitations": [],
            "status": "QUALIFIED",
        },
    }
    base_mf_b = {
        "revision": "Rev B",
        "geometry": {"stepPath": str(rev_b_step)},
        "runs": [
            {
                "runId": "thermo_fine",
                "mode": "cryo_4K_70K",
                "unitSystem": "SI_m_kg_s",
                "path": str(fine_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
            }
        ],
        "gciStudies": [
            {
                "studyId": "cryo_disp_gci",
                "mode": "cryo_4K_70K",
                "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
                "unitSystem": "SI_m_kg_s",
                "formalOrder": 2.0,
                "hValuesMm": [1.0, 2.0, 4.0],
                "finePath": str(fine_dat),
                "medPath": str(med_dat),
                "coarsePath": str(coarse_dat),
                "meshManifestPath": str(fem_dir / "thermo_fine_mesh_manifest_rev_b.json"),
                "medMeshManifestPath": str(fem_dir / "thermo_med_mesh_manifest_rev_b.json"),
                "coarseMeshManifestPath": str(fem_dir / "thermo_coarse_mesh_manifest_rev_b.json"),
            }
        ],
        "rkdPackages": [],
        "artifacts": [],
        "externalChecks": [],
        "workingClearances": [],
    }

    def _run_case(
        tag: str,
        *,
        ch_d: dict | None = None,
        mf_d: dict | None = None,
        cad_d: dict | None = None,
        fem_d: dict | None = None,
        want: str,
    ) -> tuple[dict, dict]:
        d = tmp_path / tag
        d.mkdir(parents=True, exist_ok=True)
        ch_u = copy.deepcopy(base_ch if ch_d is None else ch_d)
        mf_u = copy.deepcopy(base_mf_b if mf_d is None else mf_d)
        cad_u = copy.deepcopy(base_cad_b if cad_d is None else cad_d)
        fem_u = copy.deepcopy(base_fem_b if fem_d is None else fem_d)
        cp, cadp, femp, mp, ep = d / "c.json", d / "a.json", d / "b.json", d / "m.json", d / "ev.json"
        cp.write_text(json.dumps(ch_u), encoding="utf-8")
        cadp.write_text(json.dumps(cad_u), encoding="utf-8")
        femp.write_text(json.dumps(fem_u), encoding="utf-8")
        mf_u["workingClearances"] = [
            {"clearanceId": "shield_s1_to_vessel_radial", "cadReportPath": str(cadp), "femReportPath": str(femp)}
        ]
        mp.write_text(json.dumps(mf_u), encoding="utf-8")
        rep_a = audit_project(cp, mp, out_evidence=ep, cache_dir=tmp_path / "cache")
        pkg = json.loads(ep.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_u, pkg, charter_sha256=sha256_file(cp))
        py_out = check_package_outcome(ch_u, pkg)[0]
        assert rep_a["outcome"] == rep_v["outcome"] == py_out == want, (
            tag, rep_a["outcome"], rep_v["outcome"], py_out, rep_a["open_obligations"]
        )
        return rep_a, pkg

    _, base_pkg = _run_case("r5_control", want="PROVED")

    # --- R5-01 (E2): +502, TIP SET -> TIPSET, *INCLUDE,INPUT=ti ps.inc, and fail-closed on missing include / unresolved ref ---
    med_inp_txt = med_dat.with_suffix(".inp").read_text(encoding="utf-8")
    old_blk = "*NSET, NSET=VESSEL_INNER\n502, 507, 510, 515, 518\n"
    grp_blk = "*NSET,NSET=TIPSET\n502, 507, 510, 515, 518\n"
    for k_e2, new_blk in (
        ("sign", "*NSET,NSET=VESSEL_INNER\n262, +502,+507,+510,+515,+518\n"),
        ("innerSpace", grp_blk + "*NSET, NSET=VESSEL_INNER\n262, TIP SET\n"),
        ("incSpace", "*NSET,NSET=VESSEL_INNER\n262\n*INCLUDE,INPUT=ti ps.inc\n"),
        ("generated", "*N SET, N SET=VESSEL_INNER, GENE RATE\n262,262,1\n502,502,1\n507,507,1\n510,510,1\n515,515,1\n518,518,1\n"),
    ):
        e2d = tmp_path / f"r5_01_{k_e2}"
        e2d.mkdir()
        (e2d / "tips.inc").write_text(old_blk, encoding="utf-8")
        ip = e2d / "run.inp"
        ip.write_text(med_inp_txt.replace(old_blk, new_blk), encoding="utf-8")
        assert _parse_ccx_inp_nsets(ip)["VESSEL_INNER"] == {262, 502, 507, 510, 515, 518}, k_e2

    bad_ref_inp = tmp_path / "r5_01_bad_ref.inp"
    bad_ref_inp.write_text("*NSET,NSET=VESSEL_INNER\n262, UNKNOWN_SET\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unresolved nested NSET"):
        _parse_ccx_inp_nsets(bad_ref_inp)

    bad_inc_inp = tmp_path / "r5_01_bad_inc.inp"
    bad_inc_inp.write_text("*INCLUDE,INPUT=does_not_exist.inc\n", encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        _parse_ccx_inp_nsets(bad_inc_inp)

    # --- R5-05 (E1 e1_more & E5 e5_uniform): exact uniform check (no -2/+4 slack) & certified non-uniform lower-order bound ---
    ch_1912 = copy.deepcopy(base_ch)
    ch_1912["requirements"][-1]["gReqUm"] = 1912
    ch_1912["triadRequirements"][0]["criterion"]["limit"] = 1912.0

    # E1 more: h=[1, 2, 4.2], f=[484.3912, 479.4712, 457.1016], p=2, GCI=2.05 um -> honest u_num=3 INDETERMINATE; forged 2 -> REFUTED!
    e1m_dir = tmp_path / "r5_05_e1_more"
    e1m_dir.mkdir()
    mf_e1m = copy.deepcopy(base_mf_b)
    mf_e1m["gciStudies"][0]["hValuesMm"] = [1.0, 2.0, 4.2]
    for prop, old_s, new_s in (("med", "1.531230E-04", "1.536187E-04"), ("coarse", "1.431958E-04", "1.450007E-04")):
        src_p = Path(mf_e1m["gciStudies"][0][prop + "Path"])
        dst_p = e1m_dir / f"{prop}.dat"
        dst_p.write_text(src_p.read_text(encoding="utf-8").replace(old_s, new_s), encoding="utf-8")
        for suf in (".sta", ".log", ".inp"):
            shutil.copy(src_p.with_suffix(suf), dst_p.with_suffix(suf))
        jm = json.loads(Path(mf_e1m["gciStudies"][0][prop + "MeshManifestPath"]).read_text(encoding="utf-8"))
        jm["dat_sha256"] = sha256_file(dst_p)
        jmp = e1m_dir / f"{prop}_mm.json"
        jmp.write_text(json.dumps(jm), encoding="utf-8")
        mf_e1m["gciStudies"][0][prop + "Path"] = str(dst_p)
        mf_e1m["gciStudies"][0][prop + "MeshManifestPath"] = str(jmp)
    _, pkg_e1m = _run_case("r5_05_e1_more_honest", ch_d=ch_1912, mf_d=mf_e1m, want="INDETERMINATE")
    pkg_e1m_low = copy.deepcopy(pkg_e1m)
    pkg_e1m_low["gci"][0]["gciFineAbsUmCeil"] = 2
    pkg_e1m_low["workingClearances"][0]["fem"]["uNumUm"] = 2
    assert verify_package(ch_1912, pkg_e1m_low)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1912, pkg_e1m_low)[0] == "REFUTED"

    # E5 uniform: h=[1, 2, 4], f=[484.3912, 479.7908, 461.9631], exact GCI = 2.00000001512... um -> ceil=3; forged 2 -> REFUTED!
    e5u_dir = tmp_path / "r5_05_e5_uniform"
    e5u_dir.mkdir()
    mf_e5u = copy.deepcopy(base_mf_b)
    for prop, old_s, new_s in (("med", "1.531230E-04", "1.539383E-04"), ("coarse", "1.431958E-04", "1.498622E-04")):
        src_p = Path(mf_e5u["gciStudies"][0][prop + "Path"])
        dst_p = e5u_dir / f"{prop}.dat"
        dst_p.write_text(src_p.read_text(encoding="utf-8").replace(old_s, new_s), encoding="utf-8")
        for suf in (".sta", ".log", ".inp"):
            shutil.copy(src_p.with_suffix(suf), dst_p.with_suffix(suf))
        jm = json.loads(Path(mf_e5u["gciStudies"][0][prop + "MeshManifestPath"]).read_text(encoding="utf-8"))
        jm["dat_sha256"] = sha256_file(dst_p)
        jmp = e5u_dir / f"{prop}_mm.json"
        jmp.write_text(json.dumps(jm), encoding="utf-8")
        mf_e5u["gciStudies"][0][prop + "Path"] = str(dst_p)
        mf_e5u["gciStudies"][0][prop + "MeshManifestPath"] = str(jmp)
    _, pkg_e5u = _run_case("r5_05_e5_uniform_honest", ch_d=ch_1912, mf_d=mf_e5u, want="INDETERMINATE")
    pkg_e5u_low = copy.deepcopy(pkg_e5u)
    pkg_e5u_low["gci"][0]["gciFineAbsUmCeil"] = 2
    pkg_e5u_low["workingClearances"][0]["fem"]["uNumUm"] = 2
    assert verify_package(ch_1912, pkg_e5u_low)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1912, pkg_e5u_low)[0] == "REFUTED"

    # --- R5-06 (E1 e1_less): h=[1, 2, 3.8], p=2.348, GCI=1.655 um -> u_num=2 INDETERMINATE; forged 1 + k/D=4/1 -> REFUTED! ---
    ch_1913 = copy.deepcopy(base_ch)
    ch_1913["requirements"][-1]["gReqUm"] = 1913
    ch_1913["triadRequirements"][0]["criterion"]["limit"] = 1913.0
    mf_e1l = copy.deepcopy(base_mf_b)
    mf_e1l["gciStudies"][0]["hValuesMm"] = [1.0, 2.0, 3.8]
    fem_e1l = copy.deepcopy(base_fem_b)
    fem_e1l["u_num_um"] = 2
    _, pkg_e1l = _run_case("r5_06_e1_less_honest", ch_d=ch_1913, mf_d=mf_e1l, fem_d=fem_e1l, want="INDETERMINATE")
    pkg_e1l_low = copy.deepcopy(pkg_e1l)
    pkg_e1l_low["gci"][0]["gciFineAbsUmCeil"] = 1
    pkg_e1l_low["workingClearances"][0]["fem"]["uNumUm"] = 1
    assert verify_package(ch_1913, pkg_e1l_low)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1913, pkg_e1l_low)[0] == "REFUTED"
    pkg_e1l_exact4 = copy.deepcopy(pkg_e1l_low)
    pkg_e1l_exact4["gci"][0].update({
        "pLowerNum": 4, "pLowerDen": 1,
        "r21PowLoNum": 16, "r21PowLoDen": 1,
        "r21PowHiNum": 16, "r21PowHiDen": 1,
        "r32PowHiNum": 130321, "r32PowHiDen": 10000,
    })
    assert verify_package(ch_1913, pkg_e1l_exact4)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_1913, pkg_e1l_exact4)[0] == "REFUTED"

    # --- R5-07 (E5 e5_permille_both): forging BOTH gciFinePermille=1 and gciFinePpm=1 against maxGciPermille=1 -> REFUTED! ---
    ch_pm1 = copy.deepcopy(base_ch)
    ch_pm1["requirements"][1]["maxGciPermille"] = 1
    pkg_pm1 = copy.deepcopy(base_pkg)
    pkg_pm1["gci"][0]["gciFinePermille"] = 1
    pkg_pm1["gci"][0]["gciFinePpm"] = 1
    assert verify_package(ch_pm1, pkg_pm1)["outcome"] == "REFUTED"
    assert check_package_outcome(ch_pm1, pkg_pm1)[0] == "REFUTED"

    # --- R5-08 (E3): MAPDL string literal *SET,NOTE,'PSTRES,ON' and mismatched LOAD STEP=99 -> False! ---
    e3_dir = tmp_path / "r5_08_mapdl"
    e3_dir.mkdir()
    for tag_e3, solves_blk, ls_val, exp_pre in (
        ("on", "PSTRES,ON\nSOLVE", 1, True),
        ("message", "*SET,NOTE,'PSTRES,ON'\nSOLVE", 1, False),
        ("wrongStep", "PSTRES,ON\nSOLVE", 99, False),
        ("off2", "PSTRES,ON\nSOLVE\nPSTRES,OFF\nSOLVE", 2, False),
    ):
        op = e3_dir / f"{tag_e3}.out"
        op.write_text(
            "ANTYPE,STATIC\n" + solves_blk + f"\nLOAD STEP={ls_val} SUBSTEP=1 TIME={ls_val}.0\n"
            "*GET RFX FROM FSUM ITEM=ITEM FX VALUE= 30.0\n"
            "ANTYPE,BUCKLE\nBUCKLING ANALYSIS\n*GET BF1 FROM ACTI ITEM=SET FREQ VALUE= 6.5\nRUN COMPLETED\n",
            encoding="utf-8",
        )
        pr = e3_dir / f"{tag_e3}_pr.json"
        pr.write_text(json.dumps({"solver_sha256": sha256_file(op), "step_sha256": rev_b_sha}), encoding="utf-8")
        rr, _ = extract_solver_run(
            {"runId": f"r_{tag_e3}", "mode": "cryo_4K_70K", "unitSystem": "SI_m_kg_s", "path": str(op), "provenanceManifestPath": str(pr)},
            base_dir=e3_dir,
        )
        assert rr["analysisKind"] == "buckling" and rr["hasPrestressedStaticStep"] is exp_pre, (tag_e3, rr)

    # R5-08 (Round 6): Echoed-input + execution section MAPDL log MUST also reject LOAD STEP=99 (and accept LOAD STEP=1)!
    for tag_ec, ls_val, exp_pre in (("echo_step1", 1, True), ("echo_step99", 99, False)):
        op_ec = e3_dir / f"{tag_ec}.out"
        op_ec.write_text(
            "ANTYPE,STATIC\nPSTRES,ON\nSOLVE\nFSUM\nANTYPE,BUCKLE\nSOLVE\n"
            "***** MAPDL SOLVE    COMMAND *****\n"
            f"SET COMMAND GOT LOAD STEP={ls_val} SUBSTEP=1 CUMULATIVE ITERATION=1\n"
            "*GET RFX FROM FSUM ITEM=ITEM FX VALUE= 30.0\n"
            "PERFORM A BUCKLING ANALYSIS\n"
            "*GET BF1 FROM ACTI ITEM=SET FREQ VALUE= 6.5\nRUN COMPLETED\n",
            encoding="utf-8",
        )
        pr_ec = e3_dir / f"{tag_ec}_pr.json"
        pr_ec.write_text(json.dumps({"solver_sha256": sha256_file(op_ec), "step_sha256": rev_b_sha}), encoding="utf-8")
        rr_ec, _ = extract_solver_run(
            {"runId": f"r_{tag_ec}", "mode": "cryo_4K_70K", "unitSystem": "SI_m_kg_s", "path": str(op_ec), "provenanceManifestPath": str(pr_ec)},
            base_dir=e3_dir,
        )
        assert rr_ec["analysisKind"] == "buckling" and rr_ec["hasPrestressedStaticStep"] is exp_pre, (tag_ec, rr_ec)

    # R5-08 (Round 6): Inline log MUST NOT match future solves after the reaction line!
    op_fut = e3_dir / "inline_future_step.out"
    op_fut.write_text(
        "ANTYPE,STATIC\nPSTRES,ON\nSOLVE\n"
        "LOAD STEP=2 SUBSTEP=1 TIME=2.0\n*GET RFX FROM FSUM ITEM=ITEM FX VALUE= 30.0\n"
        "SOLVE\nANTYPE,BUCKLE\nBUCKLING ANALYSIS\n*GET BF1 FROM ACTI ITEM=SET FREQ VALUE= 6.5\nRUN COMPLETED\n",
        encoding="utf-8",
    )
    pr_fut = e3_dir / "inline_future_step_pr.json"
    pr_fut.write_text(json.dumps({"solver_sha256": sha256_file(op_fut), "step_sha256": rev_b_sha}), encoding="utf-8")
    rr_fut, _ = extract_solver_run(
        {"runId": "r_fut", "mode": "cryo_4K_70K", "unitSystem": "SI_m_kg_s", "path": str(op_fut), "provenanceManifestPath": str(pr_fut)},
        base_dir=e3_dir,
    )
    assert rr_fut["analysisKind"] == "buckling" and rr_fut["hasPrestressedStaticStep"] is False, rr_fut

    # --- R5-09 (E8): Literal §8.2 ASCII NSET names with `*` and `?` pass without wildcard expansion! ---
    ch_iv = copy.deepcopy(base_ch)
    ch_iv["requirements"] = [r for r in ch_iv["requirements"] if r["type"] != "gciConverged"]
    ch_iv["requirements"][-1].pop("gciStudyId", None)
    mf_iv = copy.deepcopy(base_mf_b)
    mf_iv["gciStudies"] = []
    for tag_nset, nset_name in (("star", "SHIELD*OUTER"), ("question", "SHIELD?OUTER")):
        sub = tmp_path / f"r5_09_{tag_nset}"
        sub.mkdir()
        d_ns = sub / "run.dat"
        d_ns.write_text(fine_dat.read_text(encoding="utf-8").replace("SHIELD_OUTER", nset_name), encoding="utf-8")
        d_ns.with_suffix(".inp").write_text(fine_dat.with_suffix(".inp").read_text(encoding="utf-8").replace("SHIELD_OUTER", nset_name), encoding="utf-8")
        for suf in (".sta", ".log"):
            shutil.copy(fine_dat.with_suffix(suf), d_ns.with_suffix(suf))
        mm_ns = sub / "mm.json"
        mm_ns.write_text(
            json.dumps({"step_sha256": rev_b_sha, "inp_sha256": sha256_file(d_ns.with_suffix(".inp")), "dat_sha256": sha256_file(d_ns)}),
            encoding="utf-8",
        )
        ch_ns = copy.deepcopy(ch_iv)
        ch_ns["requirements"][-1]["nsetA"] = nset_name
        mf_ns = copy.deepcopy(mf_iv)
        mf_ns["runs"][0]["path"] = str(d_ns)
        mf_ns["runs"][0]["meshManifestPath"] = str(mm_ns)
        fem_ns = copy.deepcopy(base_fem_b)
        fem_ns["solver_sha256"] = sha256_file(d_ns)
        fem_ns["triad_envelope"]["input_sha256"] = sha256_file(d_ns)
        fem_ns["uncertainty_kind"] = "interval_bound"
        fem_ns["source_nsets"]["nset_a"] = nset_name
        _run_case(f"r5_09_audit_{tag_nset}", ch_d=ch_ns, mf_d=mf_ns, fem_d=fem_ns, want="PROVED")

    # --- R5-11 (E9 & E10): Canonical rational unit-normal comparison (trailing zeros & -0 -> PROVED; different/ldzero -> REFUTED) ---
    for tag_e10, ch_dir, src_dir, want_e10 in (
        ("trailing", "0.60,0.80,0.00", "-0.6,-0.8,0", "PROVED"),
        ("negzero_ch", "0.6,0.8,-0", "-0.6,-0.8,0", "PROVED"),
        ("negzero_src", "0.6,0.8,0", "-0.6,-0.8,-0", "PROVED"),
        ("different", "0.8,0.6,0", "-0.6,-0.8,0", "REFUTED"),
        ("ldzero", "0.6,0.8,0", "-00.6,-0.8,0", "REFUTED"),
    ):
        ch_e10 = copy.deepcopy(ch_iv)
        ch_e10["requirements"][-1]["direction"] = ch_dir
        fem_e10 = copy.deepcopy(base_fem_b)
        fem_e10["uncertainty_kind"] = "interval_bound"
        fem_e10["dg_thermal_um"] = 291
        fem_e10["source_nsets"] = {
            "nset_a": "VESSEL_INNER",
            "nset_b": "SHIELD_OUTER",
            "method": "directional",
            "direction": src_dir,
        }
        _run_case(f"r5_11_{tag_e10}", ch_d=ch_e10, mf_d=mf_iv, fem_d=fem_e10, want=want_e10)


def test_rt44_triad12_vcrm_catalog_nullmass_cryo_init_ratvec(tmp_path: Path):
    """RT44 (Triad 1.2 v4.5.0):
    1. P0 #1 — Mandatory VCRM <-> Charter ID coverage (unbound FAIL & PASS -> REFUTED in audit,
       verify, python_gate; 1-to-many coversVcrmIds -> PROVED; excluded w/o reason -> REFUTED,
       excluded w/ reason -> PROVED + excluded_vcrm_ids; 5 separated status fields).
    2. P0 #2 — Graceful `mass_each_kg: null` & `declared_total_mass_kg: null` -> [RKD/MISSING_PART_MASS]
       without crashing while qty/callouts still run; AR 1:1 parity with live MechDfX ssot_bom_check.py.
    3. P0 #3 — Quantity Catalog v1.2 dimensional checks (`contact_area_mm2` with `"mm"` rejected),
       `part_vol_mm3:<part>` auto-populated for `cadLowerBound`/`cadUpperBound`, zero cryo regex bias
       (`cryo_test` == `inverter_full_load`), `local_observation` heat balance does not silently fall
       back to `heat_net_mW`, unambiguous isolated MAPDL `file.err` fallback.
    4. P1 — Artifact-first `eng-cert init` UX (`decisions.json`, default `.eng-cert-init`,
       `--include-dir`, `--standards-dir`, CSV BOM ambiguous header flagging, >1 STEP no auto-select).
    """
    import subprocess
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import extract_solver_run
    from engcert.init_scanner import CONFIRM_SENTINEL, scan_project_dir
    from engcert.invalidation import compute_invalidation_impact
    from engcert.pipeline import audit_project, verify_package
    from engcert.requirements import (
        QUANTITY_CATALOG_PATH,
        compute_completeness_warnings,
        validate_triad_requirement,
    )
    from engcert.rkd_extractor import extract_rkd_package
    from engcert.step_extractor import sha256_file

    # --- 1. P0 #1: Mandatory VCRM <-> Charter coverage + 5 separated status fields ---
    demo_dir = ROOT / "examples" / "triad_cryo_shield_demo"
    beam_dir = ROOT / "cases" / "cantilever_beam"
    beam_ch = json.loads((beam_dir / "charter.json").read_text(encoding="utf-8"))
    beam_mf = json.loads((beam_dir / "manifest_ok.json").read_text(encoding="utf-8"))

    # Keep manifest_ok.json in beam_dir (relative paths point to ../../examples/cantilever_beam)
    vcrm_dir = tmp_path / "vcrm_audit"
    vcrm_dir.mkdir()
    beam_mf_path = beam_dir / "manifest_ok.json"

    treq_unbound_fail = {
        "schema": "triad_requirement.v1",
        "id": "VCRM-UNBOUND-FAIL",
        "statement": "Unbound failing requirement from VCRM",
        "source_ref": "TZ §9.1",
        "mode": "static_500N",
        "target_object": "Beam",
        "verification_method": "analysis",
        "owner_tool": "femis",
        "criterion": {"metric": "max_disp_um", "op": "<=", "limit": 100.0, "unit": "um"},
        "depends_on": [],
        "analysis_status": "FAIL",
        "experimental_status": "NOT_REQUIRED",
    }
    treq_unbound_pass = dict(treq_unbound_fail, id="VCRM-UNBOUND-PASS", analysis_status="PASS")

    # 1a. Astra §1.2 counterexample: unbound FAIL and unbound PASS BOTH -> REFUTED in audit, verify, python_gate!
    for tag, bad_treq in (("fail", treq_unbound_fail), ("pass", treq_unbound_pass)):
        ch_u = copy.deepcopy(beam_ch)
        ch_u["triadRequirements"] = [bad_treq]
        ch_p = vcrm_dir / f"charter_unbound_{tag}.json"
        ev_p = vcrm_dir / f"ev_unbound_{tag}.json"
        ch_p.write_text(json.dumps(ch_u, indent=2), encoding="utf-8")
        rep = audit_project(ch_p, beam_mf_path, out_evidence=ev_p)
        assert rep["outcome"] == "REFUTED" and rep["verdict"] == "NO-GO" and rep["kernel_verified"] is True, rep
        assert rep["coverage_status"] == "INCOMPLETE", rep
        assert rep["uncovered_vcrm_ids"] == [bad_treq["id"]], rep
        assert rep["analysis_status"] == "REFUTED"
        assert rep["hardware_test_status"] == "NOT_REQUIRED"
        assert rep["human_signoff_status"] == "REQUIRED"
        assert any("[CHARTER/VCRM/" in ob for ob in rep["open_obligations"]), rep["open_obligations"]

        ev_bundle = json.loads(ev_p.read_text(encoding="utf-8"))
        rep_ver = verify_package(ch_u, ev_bundle["evidence"])
        assert rep_ver["outcome"] == "REFUTED" and rep_ver["kernel_verified"] is True
        py_out, _ = check_package_outcome(ch_u, ev_bundle["evidence"])
        assert py_out == "REFUTED"

    # 1b. 1-to-many decomposition via `coversVcrmIds` + explicit excluded entry with reason -> PROVED!
    treq_parent = dict(
        treq_unbound_pass,
        id="VCRM-PARENT-01",
        criterion={"metric": "max_disp_um", "op": "<=", "limit": 4000.0, "unit": "um"},
        analysis_status="PENDING",
        experimental_status="PENDING_HARDWARE",
        verification_method="analysis+test",
    )
    treq_excl_bad = dict(
        treq_unbound_pass,
        id="VCRM-EXCL-BAD",
        analysis_status="PENDING",
        excluded=True,
        exclusion_reason="   ",
    )
    treq_excl_ok = dict(
        treq_unbound_pass,
        id="VCRM-EXCL-OK",
        analysis_status="PENDING",
        excluded=True,
        exclusion_reason="Deferred to Proto-2 thermal vacuum campaign",
    )
    ch_cov = copy.deepcopy(beam_ch)
    ch_cov["triadRequirements"] = [treq_parent, treq_excl_ok]
    ch_cov["requirements"][3]["coversVcrmIds"] = ["VCRM-PARENT-01"]
    ch_cov_p = vcrm_dir / "charter_covered.json"
    ev_cov_p = vcrm_dir / "ev_covered.json"
    ch_cov_p.write_text(json.dumps(ch_cov, indent=2), encoding="utf-8")
    rep_cov = audit_project(ch_cov_p, beam_mf_path, out_evidence=ev_cov_p)
    assert rep_cov["outcome"] == "PROVED" and rep_cov["verdict"] == "GO" and rep_cov["kernel_verified"] is True, rep_cov
    assert rep_cov["coverage_status"] == "COMPLETE"
    assert rep_cov["uncovered_vcrm_ids"] == []
    assert rep_cov["excluded_vcrm_ids"] == ["VCRM-EXCL-OK"]
    assert len(rep_cov["excluded_requirements"]) == 1
    assert rep_cov["analysis_status"] == "PROVED"
    assert rep_cov["hardware_test_status"] == "OPEN"
    assert rep_cov["human_signoff_status"] == "REQUIRED"
    assert rep_cov["engineering_summary"]["human_signoff_status"] == "REQUIRED"
    ev_cov = json.loads(ev_cov_p.read_text(encoding="utf-8"))["evidence"]
    assert check_package_outcome(ch_cov, ev_cov)[0] == "PROVED"

    # 1c. Excluded entry with blank exclusion_reason -> REFUTED in both Lean and Python!
    ch_exbad = copy.deepcopy(ch_cov)
    ch_exbad["triadRequirements"].append(treq_excl_bad)
    rep_exbad = verify_package(ch_exbad, ev_cov)
    assert rep_exbad["outcome"] == "REFUTED" and rep_exbad["coverage_status"] == "INCOMPLETE"
    assert check_package_outcome(ch_exbad, ev_cov)[0] == "REFUTED"

    # --- 2. P0 #2: Graceful mass_each_kg: null & AR parity with MechDfX ---
    rkd_dir = tmp_path / "rkd_null_mass"
    rkd_dir.mkdir()
    fake_step = rkd_dir / "asm.step"
    fake_step.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    step_sha = sha256_file(fake_step)

    null_mass_pkg = {
        "document_header": {"designation": "ASM-NULL-1", "revision": "Rev 1"},
        "declared_total_mass_kg": None,
        "source_artifacts": {"cad_step": {"path": "asm.step", "sha256": step_sha}},
        "cad_parts": [{"part_number": "P1", "qty": 2, "mass_each_kg": None, "material": "SS304L"}],
        "bom_items": [
            {"balloon": "1", "part_number": "P1", "qty": 2, "mass_each_kg": None, "material": "SS304L", "cad_status": "modeled"},
            {"balloon": "2", "part_number": "G1", "qty": "AR", "uom": "g", "notes": "thermal paste", "mass_each_kg": None, "material": "Apiezon", "cad_status": "consumable"},
        ],
        "drawing_callouts": [
            {"balloon": "1", "part_number": "P1", "qty": 3, "material": "SS304L"},  # deliberate qty mismatch still caught!
            {"balloon": "2", "part_number": "G1", "qty": "AR", "material": "Apiezon"},
        ],
        "schematic_designators": [],
        "bom_designators": [],
    }
    nm_p = rkd_dir / "ssot_null.json"
    nm_p.write_text(json.dumps(null_mass_pkg), encoding="utf-8")
    rec_nm, prov_nm = extract_rkd_package({"packageId": "nm", "ssotPackagePath": str(nm_p)}, base_dir=rkd_dir)
    assert rec_nm["missingMassItems"] == ["bom_items:P1", "cad_parts:P1", "declared_total_mass_kg"], rec_nm["missingMassItems"]
    assert prov_nm["missing_mass_items"] == rec_nm["missingMassItems"]

    ch_rkd = {
        "projectName": "RKD_NullMass_Parity",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "rkd", "kind": "rkd"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [{
            "reqId": "R_RKD",
            "type": "rkdPackage",
            "mode": "rkd",
            "packageId": "nm",
            "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": False, "allowedStandards": []},
        }],
    }
    ev_rkd_base = {
        "revision": "Rev 1",
        "cad": {"cadHash": step_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
        "runs": [], "gci": [], "rkdPackages": [rec_nm], "artifacts": [], "externalChecks": [], "workingClearances": [],
    }
    rep_nm = verify_package(ch_rkd, ev_rkd_base)
    assert rep_nm["outcome"] == "REFUTED" and rep_nm["kernel_verified"] is True
    obs_joined = "\n".join(rep_nm["open_obligations"])
    assert "[RKD/MISSING_PART_MASS]" in obs_joined, obs_joined
    assert "full mass rollup incomplete" in obs_joined, obs_joined
    assert "BOM total mass 0ug vs declared" not in obs_joined, obs_joined
    assert "BOM <-> Drawing callouts mismatch" in obs_joined, obs_joined
    assert check_package_outcome(ch_rkd, ev_rkd_base)[0] == "REFUTED"

    # 2b. AR 1:1 parity against live MechDfX ssot_bom_check.py (AR with mass_each_kg: null + uom/notes -> PASS & PROVED!)
    ar_ok_pkg = copy.deepcopy(null_mass_pkg)
    ar_ok_pkg["declared_total_mass_kg"] = 2.0
    ar_ok_pkg["cad_parts"][0]["mass_each_kg"] = 1.0
    ar_ok_pkg["bom_items"][0]["mass_each_kg"] = 1.0
    ar_ok_pkg["drawing_callouts"][0]["qty"] = 2
    ar_ok_p = rkd_dir / "ssot_ar_ok.json"
    ar_ok_p.write_text(json.dumps(ar_ok_pkg), encoding="utf-8")
    rec_ar, _ = extract_rkd_package({"packageId": "nm", "ssotPackagePath": str(ar_ok_p)}, base_dir=rkd_dir)
    assert rec_ar["missingMassItems"] == []
    ev_ar_ok = copy.deepcopy(ev_rkd_base)
    ev_ar_ok["rkdPackages"] = [rec_ar]
    rep_ar = verify_package(ch_rkd, ev_ar_ok)
    assert rep_ar["outcome"] == "PROVED" and rep_ar["verdict"] == "GO", rep_ar

    # E2: Resolve sibling tool paths strictly from env vars or relative sibling checkout (ZERO hardcoded user paths!)
    mechdfx_env = os.environ.get("MECHDFX_SCRIPTS_DIR")
    mechdfx_dir = Path(mechdfx_env) if mechdfx_env else (ROOT.parent / "mechdfx-skill" / "scripts")
    mechdfx_ssot = mechdfx_dir / "ssot_bom_check.py"
    if os.environ.get("TRIAD_INTEGRATION_CI") == "1":
        assert mechdfx_ssot.is_file(), f"Missing MechDfX scripts in integration CI: {mechdfx_ssot}"
    if mechdfx_ssot.is_file():
        m_proc = subprocess.run(
            [sys.executable, str(mechdfx_ssot), "--input", str(ar_ok_p), "--initial-release", "--json"],
            capture_output=True, text=True, check=False,
        )
        m_json = json.loads(m_proc.stdout)
        assert m_json["status"] == "PASS", m_json

    # --- 3. P0 #3: Quantity Catalog v1.2, part_vol_mm3:<part>, zero cryo bias, local_observation & file.err ---
    cat = json.loads(QUANTITY_CATALOG_PATH.read_text(encoding="utf-8"))
    assert cat["schema"] == "triad.quantity_catalog.v1.2"
    femis_env = os.environ.get("FEMIS_SCRIPTS_DIR")
    femis_dir = Path(femis_env) if femis_env else (ROOT.parent / "femis-skill" / "repo" / "scripts")
    femis_cat = femis_dir / "quantity_catalog.json"
    if os.environ.get("TRIAD_INTEGRATION_CI") == "1":
        assert femis_cat.is_file(), f"Missing FEMis quantity_catalog.json in integration CI: {femis_cat}"
    if femis_cat.is_file():
        assert QUANTITY_CATALOG_PATH.read_bytes() == femis_cat.read_bytes()

    with pytest.raises(ValueError, match="dimensional mismatch"):
        validate_triad_requirement(dict(treq_unbound_pass, criterion={"metric": "contact_area_mm2", "op": ">=", "limit": 50.0, "unit": "mm"}))
    ok_area = validate_triad_requirement(dict(treq_unbound_pass, criterion={"metric": "contact_area_mm2", "op": ">=", "limit": 50.0, "unit": "mm2"}))
    assert ok_area["criterion"]["unit"] == "mm2"
    ok_dt = validate_triad_requirement(dict(treq_unbound_pass, criterion={"metric": "temp_rise_deltaK", "op": "<=", "limit": 5.0, "unit": "deltaK"}))
    assert ok_dt["criterion"]["unit"] == "deltaK"

    # Auto-population of `part_vol_mm3:<part>` in `cadLowerBound` / `cadUpperBound` on live STEP!
    from engcert.step_extractor import extract_step_evidence
    beam_step_p = (beam_dir / beam_mf["geometry"]["stepPath"]).resolve()
    beam_step_rep = extract_step_evidence(beam_step_p)
    real_part_name = next(iter(beam_step_rep["part_volumes_mm3"].keys()))
    ch_pv = copy.deepcopy(beam_ch)
    ch_pv["requirements"].append({
        "reqId": "R_PART_VOL",
        "type": "cadLowerBound",
        "metric": f"part_vol_mm3:{real_part_name}",
        "minVal": 1000,
    })
    ch_pv_p = vcrm_dir / "charter_part_vol.json"
    ch_pv_p.write_text(json.dumps(ch_pv, indent=2), encoding="utf-8")
    rep_pv = audit_project(ch_pv_p, beam_mf_path)
    assert rep_pv["outcome"] == "PROVED" and rep_pv["verdict"] == "GO", rep_pv

    # Zero cryo regex bias: `cryo_test` and `inverter_full_load` behave 100% identically!
    def _thermal_charter(mode_name: str, *, with_tag: bool = False) -> dict[str, Any]:
        ms: dict[str, Any] = {"name": mode_name, "kind": "physics"}
        if with_tag:
            ms["physicsTags"] = ["thermal"]
        return {
            "projectName": f"BiasCheck_{mode_name}",
            "requiredModes": [ms],
            "requirements": [
                {"reqId": "R_H", "type": "runParity", "mode": mode_name, "runId": "r1", "metric": "heat_net_mW", "target": 0, "absTol": 10, "relTolPermille": 0},
            ],
        }

    w_cryo = [w["code"] for w in compute_completeness_warnings(_thermal_charter("cryo_test"))]
    w_inv = [w["code"] for w in compute_completeness_warnings(_thermal_charter("inverter_full_load"))]
    assert w_cryo == w_inv == ["THERMAL_MODE_MISSING_TEMP_BOUND"], (w_cryo, w_inv)

    imp_cryo = compute_invalidation_impact(_thermal_charter("cryo_test", with_tag=True), ["temp_limit:Q1"])
    imp_inv = compute_invalidation_impact(_thermal_charter("inverter_full_load", with_tag=True), ["temp_limit:Q1"])
    assert imp_cryo["affected_count"] == imp_inv["affected_count"] == 1
    assert imp_cryo["fail_closed_full_invalidation"] is False
    assert imp_inv["fail_closed_full_invalidation"] is False

    # `local_observation` single unnamed MAPDL FSUM MUST NOT silently populate `heat_net_mW`,
    # and isolated `file.err` IS hashed while ambiguous shared folder `file.err` is NOT!
    iso_dir = tmp_path / "mapdl_isolated"
    iso_dir.mkdir()
    mapdl_out = iso_dir / "plug_thermal.out"
    mapdl_out.write_text(
        "ANSYS RELEASE 2026 R1\n"
        "ANTYPE,STATIC\n"
        "THERMAL ANALYSIS\n"
        "LOAD STEP= 1 SUBSTEP= 1 TIME= 1.0\n"
        "*GET Q_PLUG_FSUM FROM FSUM ITEM=ITEM HEAT VALUE= -17.000\n"
        "NUMBER OF WARNING MESSAGES ENCOUNTERED= 0\n"
        "NUMBER OF ERROR MESSAGES ENCOUNTERED= 0\n"
        "RUN COMPLETED\n"
        "***** ROUTINE COMPLETED ***** CP = 1.0\n",
        encoding="utf-8",
    )
    (iso_dir / "file.err").write_text("/COM,ANSYS ERROR FILE\n", encoding="utf-8")
    pr_iso = iso_dir / "prov.json"
    pr_iso.write_text(json.dumps({"solver_sha256": sha256_file(mapdl_out), "step_sha256": step_sha}), encoding="utf-8")
    rec_iso, prov_iso = extract_solver_run(
        {"runId": "m_iso", "mode": "thermal", "unitSystem": "SI_m_kg_s", "path": str(mapdl_out), "provenanceManifestPath": str(pr_iso)},
        base_dir=iso_dir,
    )
    iso_metric_keys = {m["key"] for m in rec_iso["metrics"]}
    assert "heat_net_mW" not in iso_metric_keys, iso_metric_keys
    assert "heat_abs_mW" in iso_metric_keys, iso_metric_keys
    assert "err" in prov_iso["bundle_files"], prov_iso["bundle_files"]

    # Shared folder with 2 `.out` files -> `file.err` is ambiguous and NOT arbitrarily hashed!
    sh_dir = tmp_path / "mapdl_shared"
    shutil.copytree(iso_dir, sh_dir)
    (sh_dir / "other_job.out").write_text("ANSYS RELEASE 2026 R1\n", encoding="utf-8")
    rec_sh, prov_sh = extract_solver_run(
        {"runId": "m_sh", "mode": "thermal", "unitSystem": "SI_m_kg_s", "path": str(sh_dir / "plug_thermal.out"), "provenanceManifestPath": str(sh_dir / "prov.json")},
        base_dir=sh_dir,
    )
    assert "err" not in prov_sh["bundle_files"], prov_sh["bundle_files"]

    # --- 4. P1: Artifact-first `eng-cert init` UX ---
    proj_dir = tmp_path / "init_ux_proj"
    proj_dir.mkdir()
    (proj_dir / "a.step").write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    (proj_dir / "b.step").write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    hidden_dir = proj_dir / ".hidden_local"
    hidden_dir.mkdir()
    (hidden_dir / "bom_rev1.csv").write_text("part_number,qty,mass,material\nP-1,2,0.5,SS304L\n", encoding="utf-8")
    std_dir = tmp_path / "std_corpus"
    std_dir.mkdir()
    (std_dir / "GOST_12345.md").write_text("# GOST 12345\n", encoding="utf-8")

    init_sum = scan_project_dir(
        proj_dir,
        out_dir=None,  # default `<project_dir>/.eng-cert-init`
        skip_step_audit=True,
        include_dirs=[".hidden_local"],
        standards_dir=std_dir,
    )
    assert Path(init_sum["out_dir"]) == (proj_dir / ".eng-cert-init").resolve()
    assert Path(init_sum["decisions_path"]).is_file()
    dec = json.loads(Path(init_sum["decisions_path"]).read_text(encoding="utf-8"))
    mf_draft = json.loads(Path(init_sum["manifest_path"]).read_text(encoding="utf-8"))
    assert mf_draft["geometry"]["stepPath"] == CONFIRM_SENTINEL  # >1 STEP NEVER auto-selected!
    cats = {d["category"] for d in dec["decisions"]}
    assert "step_selection" in cats and "bom_csv_columns" in cats, dec["decisions"]
    bom_dec = next(d for d in dec["decisions"] if d["category"] == "bom_csv_columns")
    assert "mass" in bom_dec["ambiguous_headers"]
    assert dec["standards_corpus"]["exists"] is True and dec["standards_corpus"]["file_count"] == 1
    sr = json.loads(Path(init_sum["scan_report_path"]).read_text(encoding="utf-8"))
    assert sr["bom_csv_candidates"][0]["drawing_callouts_copied"] is False


def test_rt45_astra_triad12_signoff_e1_e2_x1_f2_p1(tmp_path: Path):
    """RT45 (Addendum 1.2.1): Direct regressions for ALL Astra Triad 1.2 signoff findings (E1, X1, F2, P1 #2)."""
    from bridge.python_gate import check_package_outcome
    from engcert.fem_extractor import extract_solver_run
    from engcert.pipeline import audit_project, verify_package
    from engcert.requirements import validate_metric_unit_dimension, validate_triad_requirement
    from engcert.rkd_extractor import extract_rkd_package
    from engcert.step_extractor import sha256_file

    # --- E1 (§A4): Semantic binding for coversVcrmIds (exact Astra bind.py reproducer!) ---
    beam_dir = ROOT / "cases" / "cantilever_beam"
    beam_ch = json.loads((beam_dir / "charter.json").read_text(encoding="utf-8"))
    beam_mf_path = beam_dir / "manifest_ok.json"

    for tag, idx, limit_um, want_out, want_cov in (
        ("wrong_mode", 1, 1.0, "REFUTED", "INCOMPLETE"),   # R0b_modal_units on modal_free CANNOT cover static_500N disp <= 1!
        ("weak", 3, 1.0, "REFUTED", "INCOMPLETE"),          # max_disp_um <= 4000 CANNOT cover max_disp_um <= 1!
        ("matched", 3, 4000.0, "PROVED", "COMPLETE"),       # max_disp_um <= 4000 implies <= 4000 -> PROVED!
    ):
        ch_t = copy.deepcopy(beam_ch)
        ch_t["triadRequirements"] = [{
            "schema": "triad_requirement.v1",
            "id": "EXTRA",
            "statement": "Beam tip displacement limit",
            "source_ref": "TZ",
            "mode": "static_500N",
            "target_object": "Beam",
            "verification_method": "analysis",
            "owner_tool": "femis",
            "criterion": {"metric": "max_disp_um", "op": "<=", "limit": limit_um, "unit": "um"},
            "depends_on": [],
            "analysis_status": "PENDING",
            "experimental_status": "NOT_REQUIRED",
        }]
        ch_t["requirements"][idx]["coversVcrmIds"] = ["EXTRA"]
        ch_p = tmp_path / f"e1_{tag}.json"
        ev_p = tmp_path / f"e1_{tag}_ev.json"
        ch_p.write_text(json.dumps(ch_t, indent=2), encoding="utf-8")
        rep_a = audit_project(ch_p, beam_mf_path, out_evidence=ev_p)
        assert rep_a["outcome"] == want_out and rep_a["kernel_verified"] is True, (tag, rep_a)
        assert rep_a["coverage_status"] == want_cov, (tag, rep_a)
        if want_cov == "INCOMPLETE":
            assert rep_a["uncovered_vcrm_ids"] == ["EXTRA"], (tag, rep_a)
        ev_obj = json.loads(ev_p.read_text(encoding="utf-8"))["evidence"]
        rep_v = verify_package(ch_t, ev_obj)
        assert rep_v["outcome"] == want_out and rep_v["kernel_verified"] is True, (tag, rep_v)
        assert check_package_outcome(ch_t, ev_obj)[0] == want_out, tag

    # E1 1-to-many genuine two-sided conjunction for `within`: [>= 3500, <= 4000] implies 3750 ± 250!
    ch_2s = copy.deepcopy(beam_ch)
    ch_2s["triadRequirements"] = [{
        "schema": "triad_requirement.v1",
        "id": "EXTRA_BAND",
        "statement": "Tip displacement inside 3750 +/- 250 um",
        "source_ref": "TZ",
        "mode": "static_500N",
        "target_object": "Beam",
        "verification_method": "analysis",
        "owner_tool": "femis",
        "criterion": {"metric": "max_disp_um", "op": "within", "limit": 3750.0, "abs_tol": 250.0, "unit": "um"},
        "depends_on": [],
        "analysis_status": "PENDING",
        "experimental_status": "NOT_REQUIRED",
    }]
    ch_2s["requirements"][3]["coversVcrmIds"] = ["EXTRA_BAND"]  # <= 4000
    ch_2s["requirements"].append({
        "reqId": "R2b_disp_lower",
        "type": "runLowerBound",
        "mode": "static_500N",
        "runId": "beam_static_fine",
        "metric": "max_disp_um",
        "minVal": 3500,
        "coversVcrmIds": ["EXTRA_BAND"],
    })
    rep_2s_ok = verify_package(ch_2s, ev_obj)
    assert rep_2s_ok["outcome"] == "PROVED" and rep_2s_ok["coverage_status"] == "COMPLETE", rep_2s_ok
    assert check_package_outcome(ch_2s, ev_obj)[0] == "PROVED"

    # Weakening lower child to 3400 breaks implication of [3500, 4000] -> REFUTED!
    ch_2s_weak = copy.deepcopy(ch_2s)
    ch_2s_weak["requirements"][-1]["minVal"] = 3400
    rep_2s_weak = verify_package(ch_2s_weak, ev_obj)
    assert rep_2s_weak["outcome"] == "REFUTED" and rep_2s_weak["coverage_status"] == "INCOMPLETE", rep_2s_weak
    assert check_package_outcome(ch_2s_weak, ev_obj)[0] == "REFUTED"

    # --- X1 (§A1): Unified semantic_dimension_rules positive & negative matrix ---
    base_tr = {
        "schema": "triad_requirement.v1",
        "id": "X1_TEST",
        "statement": "Dimensional test",
        "source_ref": "TZ",
        "mode": "m1",
        "target_object": "Obj",
        "verification_method": "analysis",
        "owner_tool": "femis",
        "depends_on": [],
        "analysis_status": "PENDING",
        "experimental_status": "NOT_REQUIRED",
    }
    for bad_metric, bad_unit in (
        ("heat_load", "J"),
        ("energy_total", "W"),
        ("contact_area_mm", "mm"),
        ("contact_area_mm", "mm2"),
        ("contact_area_mm2", "mm"),
        ("temp_max_K", "deltaK"),
        ("temp_rise_deltaK", "K"),
        ("thermal_resistance", "m2*K/W"),
        ("thermal_contact_resistance", "K/W"),
    ):
        with pytest.raises(ValueError):
            validate_metric_unit_dimension(bad_metric, bad_unit)
        with pytest.raises(ValueError):
            validate_triad_requirement(dict(base_tr, criterion={"metric": bad_metric, "op": "<=", "limit": 10.0, "unit": bad_unit}))

    for ok_metric, ok_unit in (
        ("heat_load", "W"),
        ("energy_total", "J"),
        ("contact_area_mm2", "mm2"),
        ("temp_max_K", "K"),
        ("temp_rise_deltaK", "deltaK"),
        ("thermal_resistance", "K/W"),
        ("thermal_contact_resistance", "m2*K/W"),
    ):
        validate_metric_unit_dimension(ok_metric, ok_unit)
        assert validate_triad_requirement(dict(base_tr, criterion={"metric": ok_metric, "op": "<=", "limit": 10.0, "unit": ok_unit}))["criterion"]["unit"] == ok_unit

    # --- F2 (§A2): Shared folder with 2 .out + 1 file.err MUST NOT read foreign file.err! ---
    fake_step = tmp_path / "f2.step"
    fake_step.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    step_sha = sha256_file(fake_step)
    mapdl_body = (
        "ANSYS RELEASE 2026 R1\n"
        "ANTYPE,STATIC\n"
        "THERMAL ANALYSIS\n"
        "LOAD STEP= 1 SUBSTEP= 1 TIME= 1.0\n"
        "*GET Q_PLUG_FSUM FROM FSUM ITEM=ITEM HEAT VALUE= -17.000\n"
        "NUMBER OF WARNING MESSAGES ENCOUNTERED= 0\n"
        "NUMBER OF ERROR MESSAGES ENCOUNTERED= 0\n"
        "RUN COMPLETED\n"
        "***** ROUTINE COMPLETED ***** CP = 1.0\n"
    )
    sh_f2 = tmp_path / "f2_shared"
    sh_f2.mkdir()
    out_a = sh_f2 / "run_a.out"
    out_a.write_text(mapdl_body, encoding="utf-8")
    (sh_f2 / "run_b.out").write_text("ANSYS RELEASE 2026 R1\n", encoding="utf-8")
    (sh_f2 / "file.err").write_text("*** ERROR *** CP = 1.0\nforeign job error\n", encoding="utf-8")
    pr_f2 = sh_f2 / "prov.json"
    pr_f2.write_text(json.dumps({"solver_sha256": sha256_file(out_a), "step_sha256": step_sha}), encoding="utf-8")
    rec_sh, prov_sh = extract_solver_run(
        {"runId": "f2_sh", "mode": "thermal", "unitSystem": "SI_m_kg_s", "path": str(out_a), "provenanceManifestPath": str(pr_f2)},
        base_dir=sh_f2,
    )
    assert prov_sh["errFileAmbiguous"] is True
    assert "err" not in prov_sh["bundle_files"]
    assert rec_sh["solverErrors"] == 0 and rec_sh["runCompleted"] is True, rec_sh

    # Isolated dir (1 .out + 1 file.err) MUST read AND hash file.err!
    iso_f2 = tmp_path / "f2_isolated"
    iso_f2.mkdir()
    out_iso = iso_f2 / "run_a.out"
    out_iso.write_text(mapdl_body, encoding="utf-8")
    (iso_f2 / "file.err").write_text("*** ERROR *** CP = 1.0\nisolated job error\n", encoding="utf-8")
    pr_iso = iso_f2 / "prov.json"
    pr_iso.write_text(json.dumps({"solver_sha256": sha256_file(out_iso), "step_sha256": step_sha}), encoding="utf-8")
    rec_iso, prov_iso = extract_solver_run(
        {"runId": "f2_iso", "mode": "thermal", "unitSystem": "SI_m_kg_s", "path": str(out_iso), "provenanceManifestPath": str(pr_iso)},
        base_dir=iso_f2,
    )
    assert prov_iso["errFileAmbiguous"] is False
    assert "err" in prov_iso["bundle_files"] and prov_iso["bundle_files"]["err"]["path"].endswith("file.err")
    assert rec_iso["solverErrors"] > 0 and rec_iso["runCompleted"] is False, rec_iso

    # --- P1 #2 + §A3: Partial mass reporting + quantitative consumable null mass + numeric AR allowance ---
    rkd_d = tmp_path / "p1_rkd"
    rkd_d.mkdir()
    shutil.copy(fake_step, rkd_d / "asm.step")
    ch_rkd = {
        "projectName": "P1_RKD",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
        "requiredModes": [{"name": "rkd", "kind": "rkd"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [{
            "reqId": "R_RKD",
            "type": "rkdPackage",
            "mode": "rkd",
            "packageId": "p1",
            "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": False, "allowedStandards": []},
        }],
    }
    ev_rkd = {
        "revision": "Rev 1",
        "cad": {"cadHash": step_sha, "volTolMilliMm3": 1, "contactTolUm": 200, "totalSolids": 1, "invalidSolids": 0, "booleanErrors": 0, "reportedCollisionCount": 0, "collisions": [], "detachedParts": [], "totalVolumeMm3": 1000, "measurements": []},
        "runs": [], "gci": [], "rkdPackages": [], "artifacts": [], "externalChecks": [], "workingClearances": [],
    }
    # 1. Quantitative consumable with mass_each_kg=None -> MISSING_PART_MASS, partial mass reported cleanly (no fake exact 0-mismatch!)
    q_null_pkg = {
        "document_header": {"designation": "ASM-P1", "revision": "Rev 1"},
        "declared_total_mass_kg": 1.0,
        "source_artifacts": {"cad_step": {"path": "asm.step", "sha256": step_sha}},
        "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 1.0, "material": "SS304L"}],
        "bom_items": [
            {"balloon": "1", "part_number": "P1", "qty": 1, "mass_each_kg": 1.0, "material": "SS304L", "cad_status": "modeled"},
            {"balloon": "2", "part_number": "Q1", "qty": 1, "mass_each_kg": None, "material": "Tape", "cad_status": "consumable"},
        ],
        "drawing_callouts": [
            {"balloon": "1", "part_number": "P1", "qty": 1, "material": "SS304L"},
            {"balloon": "2", "part_number": "Q1", "qty": 1, "material": "Tape"},
        ],
        "schematic_designators": [],
        "bom_designators": [],
    }
    p_qn = rkd_d / "q_null.json"
    p_qn.write_text(json.dumps(q_null_pkg), encoding="utf-8")
    rec_qn, prov_qn = extract_rkd_package({"packageId": "p1", "ssotPackagePath": str(p_qn)}, base_dir=rkd_d)
    assert rec_qn["missingMassItems"] == ["bom_items:Q1"]
    assert prov_qn["mass_rollup_complete"] is False and prov_qn["known_partial_bom_mass_mg"] == 1_000_000
    ev1 = copy.deepcopy(ev_rkd)
    ev1["rkdPackages"] = [rec_qn]
    rep_qn = verify_package(ch_rkd, ev1)
    assert rep_qn["outcome"] == "REFUTED" and check_package_outcome(ch_rkd, ev1)[0] == "REFUTED"
    obs_qn = "\n".join(rep_qn["open_obligations"])
    assert "[RKD/MISSING_PART_MASS]" in obs_qn and "known_partial_bom_mass_ug=1000000000" in obs_qn
    assert "BOM total mass" not in obs_qn

    # 2. One-sided proved lower bound breach when partial known mass ALREADY exceeds declared!
    q_over_pkg = copy.deepcopy(q_null_pkg)
    q_over_pkg["declared_total_mass_kg"] = 0.5
    p_qo = rkd_d / "q_over.json"
    p_qo.write_text(json.dumps(q_over_pkg), encoding="utf-8")
    rec_qo, _ = extract_rkd_package({"packageId": "p1", "ssotPackagePath": str(p_qo)}, base_dir=rkd_d)
    ev2 = copy.deepcopy(ev_rkd)
    ev2["rkdPackages"] = [rec_qo]
    rep_qo = verify_package(ch_rkd, ev2)
    obs_qo = "\n".join(rep_qo["open_obligations"])
    assert "[RKD/MISSING_PART_MASS]" in obs_qo and "already exceeds declared" in obs_qo, obs_qo

    # 3. Numeric AR allowance (2*1.0 + 0.1 = 2.1 kg) counted ONCE -> PROVED!
    ar_num_pkg = copy.deepcopy(q_null_pkg)
    ar_num_pkg["declared_total_mass_kg"] = 2.1
    ar_num_pkg["cad_parts"][0]["qty"] = 2
    ar_num_pkg["bom_items"][0]["qty"] = 2
    ar_num_pkg["bom_items"][1] = {"balloon": "2", "part_number": "G1", "qty": "AR", "uom": "g", "mass_each_kg": 0.1, "material": "Grease", "cad_status": "consumable"}
    ar_num_pkg["drawing_callouts"][0]["qty"] = 2
    ar_num_pkg["drawing_callouts"][1] = {"balloon": "2", "part_number": "G1", "qty": "AR", "material": "Grease"}
    p_an = rkd_d / "ar_num.json"
    p_an.write_text(json.dumps(ar_num_pkg), encoding="utf-8")
    rec_an, _ = extract_rkd_package({"packageId": "p1", "ssotPackagePath": str(p_an)}, base_dir=rkd_d)
    ev3 = copy.deepcopy(ev_rkd)
    ev3["rkdPackages"] = [rec_an]
    rep_an = verify_package(ch_rkd, ev3)
    assert rep_an["outcome"] == "PROVED" and rep_an["verdict"] == "GO" and check_package_outcome(ch_rkd, ev3)[0] == "PROVED"

    # --- Round-2 E1 (exact Astra target.py reproducer): target_object <-> runId disambiguation! ---
    import subprocess
    mf_2run = json.loads(beam_mf_path.read_text(encoding="utf-8"))
    mf_2run["runs"].append({k: (v.replace("fine", "coarse") if isinstance(v, str) else v) for k, v in mf_2run["runs"][0].items()})
    for grp in [mf_2run["geometry"], *mf_2run["runs"], *mf_2run["gciStudies"]]:
        for k, v in list(grp.items()):
            if isinstance(v, str) and v.startswith(".."):
                grp[k] = str((beam_dir / v).resolve())
    mf_2run_p = tmp_path / "objs_mf.json"
    mf_2run_p.write_text(json.dumps(mf_2run, indent=2), encoding="utf-8")

    # 1. target_object="beam_static_fine", limit=3786, bound to beam_static_coarse (3784 um) -> INCOMPLETE / REFUTED!
    # 2. target_object="beam_static_fine", limit=3786, bound to beam_static_fine (3792 um) -> COMPLETE / REFUTED (3792 > 3786)!
    # 3. target_object="beam_static_fine", limit=4000, bound to beam_static_fine (3792 um) -> COMPLETE / PROVED / GO!
    # 4. Free-text target_object="Beam" with 2 distinct runs in static_500N -> ambiguous -> INCOMPLETE / REFUTED!
    for tag_r2, tgt_obj, run_id_bind, lim_r2, want_out_r2, want_cov_r2 in (
        ("wrong_run_coarse", "beam_static_fine", "beam_static_coarse", 3786, "REFUTED", "INCOMPLETE"),
        ("right_run_fine_fail", "beam_static_fine", "beam_static_fine", 3786, "REFUTED", "COMPLETE"),
        ("right_run_fine_go", "beam_static_fine", "beam_static_fine", 4000, "PROVED", "COMPLETE"),
        ("ambiguous_free_text", "Beam", "beam_static_coarse", 4000, "REFUTED", "INCOMPLETE"),
    ):
        ch_r2 = copy.deepcopy(beam_ch)
        ch_r2["requirements"][3].update({"runId": run_id_bind, "maxVal": lim_r2, "coversVcrmIds": ["EXTRA"]})
        ch_r2["triadRequirements"] = [{
            "schema": "triad_requirement.v1",
            "id": "EXTRA",
            "statement": "Fine mesh tip deflection limit",
            "source_ref": "TZ",
            "mode": "static_500N",
            "target_object": tgt_obj,
            "verification_method": "analysis",
            "owner_tool": "femis",
            "criterion": {"metric": "max_disp_um", "op": "<=", "limit": float(lim_r2), "unit": "um"},
            "depends_on": [],
            "analysis_status": "PENDING",
            "experimental_status": "NOT_REQUIRED",
        }]
        ch_r2_p = tmp_path / f"r2_{tag_r2}.json"
        ev_r2_p = tmp_path / f"r2_{tag_r2}_ev.json"
        ch_r2_p.write_text(json.dumps(ch_r2, indent=2), encoding="utf-8")
        rep_r2 = audit_project(ch_r2_p, mf_2run_p, out_evidence=ev_r2_p)
        assert rep_r2["outcome"] == want_out_r2 and rep_r2["kernel_verified"] is True, (tag_r2, rep_r2)
        assert rep_r2["coverage_status"] == want_cov_r2, (tag_r2, rep_r2)
        if want_cov_r2 == "INCOMPLETE":
            assert rep_r2["uncovered_vcrm_ids"] == ["EXTRA"], (tag_r2, rep_r2)
        ev_r2 = json.loads(ev_r2_p.read_text(encoding="utf-8"))["evidence"]
        rep_r2_v = verify_package(ch_r2, ev_r2)
        assert rep_r2_v["outcome"] == want_out_r2 and rep_r2_v["kernel_verified"] is True, (tag_r2, rep_r2_v)
        assert check_package_outcome(ch_r2, ev_r2)[0] == want_out_r2, tag_r2

    # --- Round-2 P1: dimensionally valid but non-convertible metric `eps_3d_max_mw/mW` -> structured REFUTED (no raw traceback!) ---
    for st_p1 in ("FAIL", "PASS"):
        ch_p1 = copy.deepcopy(beam_ch)
        ch_p1["triadRequirements"] = [{
            "schema": "triad_requirement.v1",
            "id": "EXTRA_UNSUP",
            "statement": "Non-canonical metric with valid mW unit",
            "source_ref": "TZ",
            "mode": "static_500N",
            "target_object": "beam_static_fine",
            "verification_method": "analysis",
            "owner_tool": "femis",
            "criterion": {"metric": "eps_3d_max_mw", "op": "<=", "limit": 10.0, "unit": "mW"},
            "depends_on": [],
            "analysis_status": st_p1,
            "experimental_status": "NOT_REQUIRED",
        }]
        ch_p1_p = tmp_path / f"r2_p1_{st_p1}.json"
        ch_p1_p.write_text(json.dumps(ch_p1, indent=2), encoding="utf-8")
        cli_proc = subprocess.run(
            [sys.executable, str(ROOT / "bin" / "eng-cert"), "audit", "--charter", str(ch_p1_p), "--manifest", str(beam_mf_path), "--json"],
            capture_output=True, text=True, check=False,
        )
        assert cli_proc.returncode == 2, (st_p1, cli_proc.returncode, cli_proc.stdout, cli_proc.stderr)
        assert "Traceback" not in cli_proc.stderr, cli_proc.stderr
        cli_json = json.loads(cli_proc.stdout)
        assert cli_json["outcome"] == "REFUTED" and cli_json["verdict"] == "NO-GO" and cli_json["kernel_verified"] is True, cli_json
        assert cli_json["coverage_status"] == "INCOMPLETE" and cli_json["uncovered_vcrm_ids"] == ["EXTRA_UNSUP"], cli_json
        assert any("EXTRA_UNSUP" in ob for ob in cli_json["open_obligations"]), cli_json["open_obligations"]
        assert check_package_outcome(ch_p1, ev_r2)[0] == "REFUTED"
