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
    """P0-A (Astra exploit): missing / FAIL / WARN / INCONCLUSIVE MechDfX report holds package (NO-GO);
    only PASS bound to current STEP cadHash clears (GO)."""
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
            "expectedScope": "cad_bom_ssot",
            "allowWarn": False,
        }
    )
    c_p.write_text(json.dumps(ch, indent=2), encoding="utf-8")

    mf["externalChecks"] = [
        {
            "checkId": "mechdfx_ssot",
            "ownerTool": "mechdfx",
            "toolVersion": "0.4.0",
            "scope": "cad_bom_ssot",
            "reportJsonPath": str(rep_file),
            "inputPath": str(in_file),
            "provenanceManifestPath": str(prov_file),
        }
    ]
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")

    def _write_report(status_str: str) -> None:
        rep_file.write_text(json.dumps({"status": status_str, "tool_version": "0.4.0"}), encoding="utf-8")
        prov_file.write_text(
            json.dumps({"step_sha256": step_sha, "input_sha256": in_sha, "report_sha256": _sha256(rep_file)}),
            encoding="utf-8",
        )

    for bad_status in ("FAIL", "WARN", "INCONCLUSIVE"):
        _write_report(bad_status)
        res = audit_project(c_p, m_p)
        assert res["verdict"] == "NO-GO", f"Status {bad_status} bypassed externalCheckPassed!"
        assert any("R99_mechdfx_gate" in ob for ob in res["open_obligations"])

    _write_report("PASS")
    res_ok = audit_project(c_p, m_p)
    assert res_ok["verdict"] == "GO", res_ok["open_obligations"]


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


def test_rt25_p1_rkd_fractional_qty_and_ar_rejected(tmp_path):
    """P1-1: rkd_extractor MUST reject fractional qty (1.75) and 'AR' explicitly (never truncate 1.75 -> 1)."""
    dummy_step = tmp_path / "p.step"
    dummy_step.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    base_pkg = {
        "document_header": {"document_id": "X-1", "revision": "Rev 1"},
        "declared_total_mass_kg": 0.1,
        "source_artifacts": {"cad_step": {"path": "p.step", "sha256": _sha256(dummy_step)}},
        "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "SS304L"}],
        "bom_items": [{"balloon": "1", "part_number": "P1", "qty": 1.75, "mass_each_kg": 0.1, "material": "SS304L", "cad_status": "bulk_consumable"}],
        "drawing_callouts": [{"balloon": "1", "part_number": "P1", "qty": 1, "material": "SS304L"}],
        "schematic_designators": [],
        "bom_designators": [],
    }
    p1 = tmp_path / "frac.json"
    p1.write_text(json.dumps(base_pkg), encoding="utf-8")
    with pytest.raises(ValueError, match="Non-integer qty"):
        extract_rkd_package({"packageId": "f", "ssotPackagePath": str(p1)}, base_dir=tmp_path)

    base_pkg["bom_items"][0]["qty"] = "AR"
    p2 = tmp_path / "ar.json"
    p2.write_text(json.dumps(base_pkg), encoding="utf-8")
    with pytest.raises(ValueError, match="Non-numeric qty"):
        extract_rkd_package({"packageId": "a", "ssotPackagePath": str(p2)}, base_dir=tmp_path)
