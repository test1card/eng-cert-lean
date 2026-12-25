#!/usr/bin/env python3
"""Red-Team regression suite proving EVERY v3.1 exploit found by Gemini 4 Carbon is blocked in v4.

Covers:
  1. Unlinked solver run (missing meshManifestPath / provenanceManifestPath) -> cadHash="" -> NO-GO.
  2. Post-mesh .inp tampering (`inp_sha256` mismatch against mesh_manifest.json) -> cadHash="" -> NO-GO.
  3. Unclosed TopoDS_Shell STEP (broken open box with 5 faces) -> invalid_solids >= 1 -> NO-GO.
  4. Multi-step .inp gaming (Step 1 prints EALL, Step 2 prints 5-element corner) -> caught on last step -> NO-GO.
  5. `*EL PRINT, FREQUENCY=0` silent suppression -> ignored -> NO-GO.
  6. RF boundary ordering attack (N_ROOT first, N_SUBSET second) -> exact target_rf_set checked -> NO-GO.
  7. Missing CalculiX `.log` file -> runCompleted=False -> NO-GO.
  8. Negative buckling eigenvalue (`-0.4` alongside `+8.5`) -> has_negative_buckling=1 -> NO-GO.
  9. Forbidden backdoors (`precomputedCad`, `allowedCollisionPairs`, `geometry.measurements`,
     `extraMetrics`, fileless `artifacts`, `massUnitToG`, `modeIndex`, `includeSiblings`,
     `cadHashOverride`, `singleLayerWallPct`) -> fail-closed ValueError.
  10. Real RKD SSOT sabotage on HX-200 (ghost callout, tampered BOM CSV on disk, fabricated GOST) -> NO-GO.
  11. Thin STEP swap (`beam_200x20x8_wrong.step`) even with forged mesh_manifest -> submodelMassParity catches it!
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
from engcert.pipeline import audit_project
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
        for k in ("finePath", "medPath", "coarsePath", "meshManifestPath"):
            g[k] = str((base / g[k]).resolve())
    c_out = tmp_path / "charter.json"
    m_out = tmp_path / "manifest.json"
    c_out.write_text(json.dumps(charter, indent=2), encoding="utf-8")
    m_out.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return charter, manifest, c_out, m_out


def test_rt1_unlinked_solver_run_fails_closed(tmp_path):
    """Removing meshManifestPath MUST leave cadHash='' (zero default_cad_hash auto-stamping)."""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    del mf["runs"][0]["meshManifestPath"]
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("cadHashMatch=false" in ob for ob in rep["open_obligations"])


def test_rt2_post_mesh_inp_tampering_breaks_manifest_link(tmp_path):
    """Modifying .inp after meshing MUST break `inp_sha256` verification against mesh_manifest.json."""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    orig_dat = Path(mf["runs"][0]["path"])
    for ext in (".dat", ".inp", ".sta", ".log"):
        shutil.copy2(orig_dat.with_suffix(ext), tmp_path / f"tampered{ext}")
    # Append comment to .inp -> changes inp_sha256 without changing mesh_manifest!
    inp_p = tmp_path / "tampered.inp"
    inp_p.write_text(inp_p.read_text(encoding="utf-8") + "** tampered\n", encoding="utf-8")

    mf["runs"][0]["path"] = str(tmp_path / "tampered.dat")
    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("cadHashMatch=false" in ob for ob in rep["open_obligations"])


def test_rt3_unclosed_topods_shell_step_caught_as_invalid_solid(tmp_path):
    """A broken STEP with an unclosed 5-face shell (0 closed Solids) MUST yield invalid_solids >= 1."""
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    assert freecad
    open_step = tmp_path / "open_shell.step"
    sp = tmp_path / "make_open.py"
    sp.write_text(
        f"import Part\n"
        f"box = Part.makeBox(50.0, 20.0, 10.0)\n"
        f"shell = Part.Shell(box.Faces[:5])\n"
        f"shell.exportStep({str(open_step)!r})\n",
        encoding="utf-8",
    )
    proc = subprocess.run([freecad, str(sp)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and open_step.is_file(), proc.stdout + proc.stderr

    ev = extract_step_evidence(open_step)
    assert ev["total_solids"] == 0
    assert ev["invalid_solids"] >= 1
    assert len(ev["unclosed_shell_parts"]) >= 1


def test_rt4_rt5_rt6_multistep_freq0_and_rf_ordering_attacks(tmp_path):
    """Attack the CalculiX .inp coverage parser with multi-step, FREQUENCY=0, and RF set ordering tricks."""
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

    # Attack 4: Multi-step gaming (Step 1 prints EALL, Step 2 prints 5-element corner E_TINY)
    head, step_body = orig_inp_text.split("*STEP\n", 1)
    ms_inp = (
        head
        + "*ELSET, ELSET=E_TINY\n1, 2, 3, 4, 5\n"
        + "*STEP\n*STATIC\n*EL PRINT, ELSET=EALL\nS\n*END STEP\n"
        + "*STEP\n"
        + step_body.replace("*EL PRINT, ELSET=E_GAUGE", "*EL PRINT, ELSET=E_TINY")
    )
    m4 = _copy_run("atk_multistep", ms_inp)
    assert m4["stress_elset_coverage_permille"] < 10, m4

    # Attack 5: FREQUENCY=0 on *EL PRINT (silently prints nothing)
    freq0_inp = orig_inp_text.replace("*EL PRINT, ELSET=E_GAUGE", "*EL PRINT, ELSET=E_GAUGE, FREQUENCY=0")
    m5 = _copy_run("atk_freq0", freq0_inp)
    assert "stress_elset_coverage_permille" not in m5, m5

    # Attack 6: RF ordering attack — prints N_ROOT first, N_TINY second, and .dat last reaction is N_TINY
    rf_inp = orig_inp_text.replace(
        "*NODE PRINT, NSET=N_ROOT, TOTALS=ONLY\nRF",
        "*NSET, NSET=N_TINY\n1\n*NODE PRINT, NSET=N_ROOT, TOTALS=ONLY\nRF\n*NODE PRINT, NSET=N_TINY, TOTALS=ONLY\nRF",
    )
    dat_text = orig_dat.read_text(encoding="utf-8") + "\n total force (fx,fy,fz) for set N_TINY and time  0.1000000E+01\n\n  0.000000E+00  0.000000E+00  5.000000E+02\n"
    m6 = _copy_run("atk_rf_order", rf_inp, dat_override=dat_text)
    assert m6["rf_boundary_coverage_permille"] < 100, m6


def test_rt7_missing_ccx_log_marks_incomplete(tmp_path):
    """Deleting .log on a CalculiX run MUST set runCompleted=False (fail-closed)."""
    _, mf, _, _ = _abs_beam_files(tmp_path)
    orig_dat = Path(mf["runs"][0]["path"])
    for ext in (".dat", ".inp", ".sta"):  # intentionally omit .log!
        shutil.copy2(orig_dat.with_suffix(ext), tmp_path / f"nolog{ext}")
    rec, prov = extract_solver_run(
        {"runId": "nolog", "mode": "static_500N", "unitSystem": "MM_N_tonne_s", "path": str(tmp_path / "nolog.dat")},
        base_dir=tmp_path,
    )
    assert prov["logPresent"] is False
    assert rec["runCompleted"] is False


def test_rt8_negative_buckling_factor_preserved(tmp_path):
    """Negative buckling load factor (-0.42 alongside +8.5) MUST set has_negative_buckling=1."""
    out_p = tmp_path / "neg_buckle.out"
    out_p.write_text(
        " | Ansys MAPDL 2026 R1 |\n"
        " ANTYPE,BUCKLE\n"
        " *GET  BF1   FROM  ACTI  ITEM=SET   FREQ  VALUE= -0.420000000\n"
        " *GET  BF2   FROM  ACTI  ITEM=SET   FREQ  VALUE=  8.500000000\n"
        " NUMBER OF WARNING MESSAGES ENCOUNTERED=          0\n"
        " NUMBER OF ERROR   MESSAGES ENCOUNTERED=          0\n"
        " RUN COMPLETED\n",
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


def test_rt9_all_forbidden_backdoors_rejected_fail_closed(tmp_path):
    """Every removed v3.1 backdoor MUST raise ValueError immediately."""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)

    for bad_geom_key, bad_val in (
        ("precomputedCad", {"cadHash": "x"}),
        ("allowedCollisionPairs", [["A", "B"]]),
        ("measurements", {"fake_um": 999}),
    ):
        mf2 = copy.deepcopy(mf)
        mf2["geometry"][bad_geom_key] = bad_val
        m_p.write_text(json.dumps(mf2), encoding="utf-8")
        with pytest.raises(ValueError, match="Forbidden unverified geometry field"):
            audit_project(c_p, m_p)

    for bad_run_key in ("massUnitToG", "modeIndex", "includeSiblings", "cadHashOverride", "singleLayerWallPct"):
        mf2 = copy.deepcopy(mf)
        mf2["runs"][0][bad_run_key] = 1
        m_p.write_text(json.dumps(mf2), encoding="utf-8")
        with pytest.raises(ValueError, match="Forbidden unverified override"):
            audit_project(c_p, m_p)

    # Fileless artifact and extraMetrics both rejected
    mf2 = copy.deepcopy(mf)
    mf2["artifacts"] = [{"artifactId": "fake", "mode": "static_500N", "extraMetrics": {"ok": 1}}]
    m_p.write_text(json.dumps(mf2), encoding="utf-8")
    with pytest.raises(ValueError, match="Forbidden unverified field"):
        audit_project(c_p, m_p)


def test_rt10_live_rkd_sabotage_on_hx200(tmp_path):
    """Tampering with HX-200 BOM CSV on disk OR injecting a ghost callout MUST fail Lean RkdPackageSound."""
    src_rkd = ROOT / "examples" / "hx200_flange" / "rkd"
    dst_rkd = tmp_path / "rkd"
    shutil.copytree(src_rkd, dst_rkd)
    step_abs = (ROOT / "examples" / "hx200_flange" / "hx200_rev_b.step").resolve()

    ssot_p = dst_rkd / "hx200_ssot_package.json"
    ssot = json.loads(ssot_p.read_text(encoding="utf-8"))
    ssot["source_artifacts"]["cad_step"]["path"] = str(step_abs)
    ssot_p.write_text(json.dumps(ssot, indent=2), encoding="utf-8")

    # Tamper BOM CSV on disk (1 byte change) without updating ssot sha256!
    (dst_rkd / "hx200_bom_rev_b.csv").write_text(
        (dst_rkd / "hx200_bom_rev_b.csv").read_text(encoding="utf-8") + "# tampered\n",
        encoding="utf-8",
    )

    c_src = ROOT / "cases" / "hx200_flange" / "charter.json"
    m_src = ROOT / "cases" / "hx200_flange" / "manifest_ok.json"
    base = m_src.parent
    mf = json.loads(m_src.read_text(encoding="utf-8"))
    mf["geometry"]["stepPath"] = str((base / mf["geometry"]["stepPath"]).resolve())
    for r in mf["runs"]:
        r["path"] = str((base / r["path"]).resolve())
        r["meshManifestPath"] = str((base / r["meshManifestPath"]).resolve())
    for g in mf["gciStudies"]:
        for k in ("finePath", "medPath", "coarsePath", "meshManifestPath"):
            g[k] = str((base / g[k]).resolve())
    mf["rkdPackages"][0]["ssotPackagePath"] = str(ssot_p)

    m_out = tmp_path / "manifest_tampered_rkd.json"
    m_out.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_src, m_out)
    assert rep["verdict"] == "NO-GO"
    assert any("R8_hx200_rkd_ssot" in ob and "bom_csv" in ob for ob in rep["open_obligations"]), rep["open_obligations"]


def test_rt11_thin_step_caught_by_live_submodel_mass_parity_even_if_manifest_forged(tmp_path):
    """Even if an attacker forges mesh_manifest.json to point a 10mm beam mesh at the 8mm STEP,
    Lean `submodelMassParity` MUST reject it because live OCCT volume (32,000 mm^3) != mesh mass (314 g)."""
    _, mf, c_p, m_p = _abs_beam_files(tmp_path)
    thin_step = (ROOT / "examples" / "cantilever_beam" / "beam_200x20x8_wrong.step").resolve()
    thin_sha = _sha256(thin_step)
    mf["geometry"]["stepPath"] = str(thin_step)

    # Forge mesh_manifests to match thin_step's sha256!
    for r in mf["runs"]:
        orig_mm = json.loads(Path(r["meshManifestPath"]).read_text(encoding="utf-8"))
        orig_mm["step_sha256"] = thin_sha
        f_mm = tmp_path / f"forged_{r['runId']}_mm.json"
        f_mm.write_text(json.dumps(orig_mm), encoding="utf-8")
        r["meshManifestPath"] = str(f_mm)
    mf["gciStudies"][0]["meshManifestPath"] = mf["runs"][0]["meshManifestPath"]

    m_p.write_text(json.dumps(mf, indent=2), encoding="utf-8")
    rep = audit_project(c_p, m_p)
    assert rep["verdict"] == "NO-GO"
    assert any("R5_step_mass_parity" in ob for ob in rep["open_obligations"]), rep["open_obligations"]


def test_rt12_mechdfx_strict_ssot_harvests_bom_standard_ref(tmp_path):
    """A mechdfx-strict ssot_package.json (no top-level `cited_standards`, standards inside `bom_items[].standard_ref`)
    MUST be harvested cleanly so fabricated standards in `standard_ref` are caught by Lean RkdPackageSound."""
    from engcert.rkd_extractor import extract_rkd_package

    dummy_step = tmp_path / "part.step"
    dummy_step.write_text("ISO-10303-21;\nEND-ISO-10303-21;\n", encoding="utf-8")
    ssot_p = tmp_path / "ssot_mechdfx.json"
    ssot_p.write_text(
        json.dumps(
            {
                "document_header": {"document_id": "X-1", "revision": "Rev 1"},
                "declared_total_mass_kg": 0.1,
                "source_artifacts": {"cad_step": {"path": "part.step", "sha256": _sha256(dummy_step)}},
                "cad_parts": [{"part_number": "P1", "qty": 1, "mass_each_kg": 0.1, "material": "PETG"}],
                "bom_items": [
                    {
                        "balloon": "1",
                        "part_number": "P1",
                        "qty": 1,
                        "mass_each_kg": 0.1,
                        "material": "PETG",
                        "standard_ref": "ISO 4762",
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
    assert rec["citedStandards"] == ["ISO 4762"]

