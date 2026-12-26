#!/usr/bin/env python3
"""End-to-end CLI tests across 3 independent live engineering domains (v4.1)."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engcert.pipeline import audit_project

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


def test_check_spec_v44_all_32_theorems():
    res = _run_cli("check-spec")
    assert res.returncode == 0, res.stderr + res.stdout
    for thm in (
        "EngCert.Core.unit_system_scales_positive",
        "EngCert.Core.unit_system_power_consistent",
        "EngCert.Core.gci_sound_forbids_tied_or_divergent",
        "EngCert.Core.evalUpperBound_proved_sound",
        "EngCert.Core.evalUpperBound_refuted_sound",
        "EngCert.Core.evalUpperBound_indeterminate_straddles",
        "EngCert.Core.evalLowerBound_proved_sound",
        "EngCert.Core.evalLowerBound_refuted_sound",
        "EngCert.Core.evalLowerBound_indeterminate_straddles",
        "EngCert.Core.interval_add_encloses",
        "EngCert.Core.interval_sub_encloses",
        "EngCert.Core.temp_reference_examples",
        "EngCert.Core.working_clearance_proved_sound",
        "EngCert.Core.working_clearance_refuted_sound",
        "EngCert.Core.working_clearance_monotonic_in_penalties",
        "EngCert.Core.rkd_cad_bom_qty_parity",
        "EngCert.Core.rkd_no_ghost_callout",
        "EngCert.Core.rkd_qty_kind_discipline",
        "EngCert.Core.rkd_schematic_designators_closed",
        "EngCert.Core.rkd_all_source_digests_verified",
        "EngCert.qualified_physics_modes_backed_by_solver_physics",
        "EngCert.qualified_unifies_all_revisions",
        "EngCert.qualified_gci_bound_to_run_and_monotone",
        "EngCert.qualified_cross_solver_truly_independent",
        "EngCert.qualified_forbids_unauthorized_cad_defects",
        "EngCert.qualified_working_clearance_guaranteed",
        "EngCert.qualified_external_check_content_verified",
        "EngCert.qualified_forbids_failed_hardware_test",
        "EngCert.qualified_working_clearance_bound_to_verified_run_and_pair",
        "EngCert.qualified_thermal_bound_forbids_modal_or_unknown",
        "EngCert.package_indeterminate_implies_not_qualified",
        "EngCert.diagnose_iff_qualified",
    ):
        assert thm in res.stdout, f"Missing theorem {thm} in check-spec output"
    assert "sorryAx" not in res.stdout
    assert "ofReduceBool" not in res.stdout


def test_domain1_cantilever_beam_live_v41_and_verify_envelope(tmp_path):
    cert = tmp_path / "BeamCert.lean"
    ev_bundle = tmp_path / "beam_ev.json"
    r_ok = _run_cli(
        "audit",
        "--charter", "cases/cantilever_beam/charter.json",
        "--manifest", "cases/cantilever_beam/manifest_ok.json",
        "--out-cert", str(cert),
        "--out-evidence", str(ev_bundle),
        "--json",
    )
    assert r_ok.returncode == 0, r_ok.stderr + r_ok.stdout
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["verdict"] == "GO"
    assert d_ok["outcome"] == "PROVED"
    assert d_ok["kernel_verified"] is True
    assert d_ok["charter_sha256"]
    assert cert.is_file() and ev_bundle.is_file()

    # P1 fix verification: `eng-cert verify` MUST accept `--out-evidence` bundle directly!
    r_ver = _run_cli(
        "verify",
        "--charter", "cases/cantilever_beam/charter.json",
        "--evidence", str(ev_bundle),
        "--expected-charter-sha256", d_ok["charter_sha256"],
        "--json",
    )
    assert r_ver.returncode == 0, r_ver.stderr + r_ver.stdout
    d_ver = json.loads(r_ver.stdout)
    assert d_ver["verdict"] == "GO"
    assert d_ver["charter_sha256"] == d_ok["charter_sha256"]

    # P1 fix verification: failing audit with same `--out-cert` MUST delete stale green cert!
    r_bad = _run_cli(
        "audit",
        "--charter", "cases/cantilever_beam/charter.json",
        "--manifest", "cases/cantilever_beam/manifest_bad.json",
        "--out-cert", str(cert),
        "--json",
    )
    assert r_bad.returncode == 2
    assert not cert.exists(), "Stale Cert.lean MUST be deleted when audit returns NO-GO!"
    d_bad = json.loads(r_bad.stdout)
    assert d_bad["verdict"] == "NO-GO"
    assert d_bad["outcome"] == "REFUTED"
    obs = d_bad["open_obligations"]
    assert any("R1_reaction_balance" in ob for ob in obs)
    assert any("R2_tip_deflection_limit" in ob for ob in obs)
    assert any("R3_gauge_mises_below_yield" in ob for ob in obs)
    assert any("R4_gci_tip_disp_converged" in ob for ob in obs)


def test_domain2_hx200_flange_live_2p5MPa_ccx_and_rkd_v41(tmp_path):
    # P1-1: HX-200 raw RKD package MUST pass MechDfX 0.4.0 ssot_bom_check.py with exit 0!
    mechdfx_ssot = MECHDFX_SCRIPTS / "ssot_bom_check.py"
    if mechdfx_ssot.is_file():
        mres = subprocess.run(
            [
                sys.executable,
                str(mechdfx_ssot),
                "--input", "examples/hx200_flange/rkd/hx200_ssot_package.json",
                "--initial-release",
                "--bom-csv", "examples/hx200_flange/rkd/hx200_bom_rev_b.csv",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert mres.returncode == 0, f"MechDfX ssot_bom_check failed:\n{mres.stdout}\n{mres.stderr}"

    cert = tmp_path / "Hx200Cert.lean"
    r_ok = _run_cli(
        "audit",
        "--charter", "cases/hx200_flange/charter.json",
        "--manifest", "cases/hx200_flange/manifest_ok.json",
        "--out-cert", str(cert),
        "--json",
    )
    assert r_ok.returncode == 0, r_ok.stderr + r_ok.stdout
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["verdict"] == "GO"
    assert d_ok["kernel_verified"] is True
    assert d_ok["extraction"]["step"]["total_solids"] == 16  # separated bolts + nuts!
    run0_m = d_ok["extraction"]["runs"][0]["metrics"]
    assert run0_m["reaction_mag_mN"] > 90_000_000  # genuine 2.5 MPa (>90 kN)!
    assert run0_m["applied_pressure_kPa_min"] == 2500
    assert run0_m["applied_pressure_kPa_max"] == 2500
    assert d_ok["extraction"]["rkdPackages"][0]["n_bom_items"] == 10
    assert cert.is_file()

    r_bad = _run_cli(
        "audit",
        "--charter", "cases/hx200_flange/charter.json",
        "--manifest", "cases/hx200_flange/manifest_flawed.json",
        "--json",
    )
    assert r_bad.returncode == 2
    d_bad = json.loads(r_bad.stdout)
    assert d_bad["verdict"] == "NO-GO"
    assert d_bad["extraction"]["step"]["static_collisions"] >= 3
    obs = d_bad["open_obligations"]
    assert any("Bolt_M16_01" in ob for ob in obs)
    assert any("R8_hx200_rkd_ssot" in ob for ob in obs)


def test_init_scanner_emits_three_clean_files_and_fails_closed(tmp_path):
    out_dir = tmp_path / "hx_init"
    r = _run_cli("init", "examples/hx200_flange", "--out-dir", str(out_dir))
    assert r.returncode == 0, r.stderr + r.stdout
    ch_p = out_dir / "charter.draft.json"
    mf_p = out_dir / "manifest.draft.json"
    sr_p = out_dir / "scan_report.json"
    assert ch_p.is_file() and mf_p.is_file() and sr_p.is_file()

    ch_text = ch_p.read_text(encoding="utf-8")
    assert "_observed" not in ch_text
    assert "__CONFIRM_FROM_TZ__" in ch_text

    mf = json.loads(mf_p.read_text(encoding="utf-8"))
    sr = json.loads(sr_p.read_text(encoding="utf-8"))
    assert "volTolMm3" not in mf["geometry"]
    # P1-2: Multi-STEP directory MUST NOT auto-pick largest STEP (hx200_draft_a.step); require explicit confirmation!
    assert mf["geometry"]["stepPath"] == "__CONFIRM_FROM_TZ__"
    assert sr.get("step_selection_reason") == "ambiguous_multiple_step_files_require_explicit_selection"
    assert len(mf["runs"]) >= 4
    assert len(mf["gciStudies"]) == 1
    assert len(mf["rkdPackages"]) == 1

    # Explicit --step override resolves cleanly
    out_dir2 = tmp_path / "hx_init_explicit"
    r2 = _run_cli(
        "init",
        "examples/hx200_flange",
        "--step", "examples/hx200_flange/hx200_rev_b.step",
        "--skip-step-audit",
        "--out-dir", str(out_dir2),
    )
    assert r2.returncode == 0, r2.stderr + r2.stdout
    mf2 = json.loads((out_dir2 / "manifest.draft.json").read_text(encoding="utf-8"))
    assert mf2["geometry"]["stepPath"].endswith("hx200_rev_b.step")

    with pytest.raises(ValueError, match="__CONFIRM_FROM_TZ__"):
        audit_project(ch_p, mf_p)


def test_python_311_ast_syntax_compatibility():
    """P1-7: Every runtime Python module MUST parse cleanly under Python 3.11 syntax (no PEP 701 backslashes in f-strings)."""
    targets = [
        ROOT / "bin" / "eng-cert",
        *sorted((ROOT / "engcert").glob("*.py")),
        *sorted((ROOT / "bridge").glob("*.py")),
    ]
    assert len(targets) >= 7
    for p in targets:
        ast.parse(p.read_text(encoding="utf-8"), filename=str(p), feature_version=(3, 11))


@pytest.mark.skipif(not (FEMIS_ROOT / "open-cryostat-demo/cad/cryostat_open.step").is_file(), reason="local dataset absent")
def test_domain3_open_cryostat_catches_cad_log_and_marginal_gci():
    r_raw = _run_cli(
        "audit",
        "--charter", "cases/open_cryostat/charter.json",
        "--manifest", "cases/open_cryostat/manifest_raw.json",
        "--cache-dir", str(CACHE_DIR),
        "--json",
    )
    assert r_raw.returncode == 2
    d_raw = json.loads(r_raw.stdout)
    assert len(d_raw["open_obligations"]) >= 3

    r_sm = _run_cli(
        "audit",
        "--charter", "cases/open_cryostat/charter.json",
        "--manifest", "cases/open_cryostat/manifest_smoothed.json",
        "--cache-dir", str(CACHE_DIR),
        "--json",
    )
    assert r_sm.returncode == 2
    d_sm = json.loads(r_sm.stdout)
    obs = d_sm["open_obligations"]
    assert any("Unauthorized detached part" in ob for ob in obs)
    assert any("completed=false" in ob for ob in obs)
    assert any("GciStatus.marginal" in ob for ob in obs)


@pytest.mark.skipif(not (FEMIS_ROOT / "cryo-k-meter-v2/cad/kti2_full_assembly.step").is_file(), reason="local dataset absent")
def test_domain3_kti2_rev34_full_805_solids_and_125row_rkd_go():
    r34 = _run_cli(
        "audit",
        "--charter", "cases/kti2_rev34/charter.json",
        "--manifest", "cases/kti2_rev34/manifest.json",
        "--cache-dir", str(CACHE_DIR),
        "--json",
    )
    assert r34.returncode == 0, r34.stderr + r34.stdout
    d34 = json.loads(r34.stdout)
    assert d34["verdict"] == "GO"
    assert d34["kernel_verified"] is True
    assert d34["extraction"]["step"]["total_solids"] == 805
    assert d34["extraction"]["step"]["static_collisions"] == 0
    assert d34["extraction"]["rkdPackages"][0]["n_bom_items"] == 125
    assert d34["extraction"]["rkdPackages"][0]["n_source_digests"] == 17
    # Triad 1.0 §4 completeness warning: cryo_4K_70K has heat_abs_mW with zero temp_* bounds!
    cw_codes = [w["code"] for w in d34.get("completeness_warnings", [])]
    assert "THERMAL_MODE_MISSING_TEMP_BOUND" in cw_codes, d34.get("completeness_warnings")


def test_domain4_working_clearance_demo_all_5_states(tmp_path):
    """Triad 1.0 §7 live cross-disciplinary Working Clearance demo across all 5 states."""
    ch = "cases/working_clearance_demo/charter.json"
    cert = tmp_path / "WcCert.lean"

    # 1. PROVED (GO, exit 0)
    r_ok = _run_cli(
        "audit", "--charter", ch,
        "--manifest", "cases/working_clearance_demo/manifest_proved.json",
        "--out-cert", str(cert), "--json",
    )
    assert r_ok.returncode == 0, r_ok.stderr + r_ok.stdout
    d_ok = json.loads(r_ok.stdout)
    assert d_ok["verdict"] == "GO"
    assert d_ok["outcome"] == "PROVED"
    assert d_ok["kernel_verified"] is True
    assert cert.is_file()
    assert any(w["code"] == "EXPERIMENTAL_VERIFICATION_OPEN" for w in d_ok["completeness_warnings"])

    # 2. INDETERMINATE (NO-GO, exit 3, kernel-proved PackageIndeterminate!)
    r_ind = _run_cli(
        "audit", "--charter", ch,
        "--manifest", "cases/working_clearance_demo/manifest_indeterminate.json",
        "--out-cert", str(cert), "--json",
    )
    assert r_ind.returncode == 3, r_ind.stderr + r_ind.stdout
    assert not cert.exists(), "Stale Cert.lean MUST be deleted on INDETERMINATE!"
    d_ind = json.loads(r_ind.stdout)
    assert d_ind["verdict"] == "NO-GO"
    assert d_ind["outcome"] == "INDETERMINATE"
    assert d_ind["status"] == "INDETERMINATE"
    assert d_ind["kernel_verified"] is True

    # 3. REFUTED (NO-GO, exit 2 — clearance definitively violated)
    r_ref = _run_cli(
        "audit", "--charter", ch,
        "--manifest", "cases/working_clearance_demo/manifest_refuted.json", "--json",
    )
    assert r_ref.returncode == 2, r_ref.stderr + r_ref.stdout
    d_ref = json.loads(r_ref.stdout)
    assert d_ref["verdict"] == "NO-GO"
    assert d_ref["outcome"] == "REFUTED"
    assert d_ref["kernel_verified"] is True

    # 4. NO-GO on agent_assumption provenance (exit 2)
    r_aa = _run_cli(
        "audit", "--charter", ch,
        "--manifest", "cases/working_clearance_demo/manifest_agent_assumption.json", "--json",
    )
    assert r_aa.returncode == 2, r_aa.stderr + r_aa.stdout
    d_aa = json.loads(r_aa.stdout)
    assert d_aa["outcome"] == "REFUTED"
    assert any("noAgentAssump=false" in ob for ob in d_aa["open_obligations"])

    # 5. NO-GO on CAD SHA-256 mismatch between CAD and FEM (exit 2)
    r_mm = _run_cli(
        "audit", "--charter", ch,
        "--manifest", "cases/working_clearance_demo/manifest_cad_mismatch.json", "--json",
    )
    assert r_mm.returncode == 2, r_mm.stderr + r_mm.stdout
    d_mm = json.loads(r_mm.stdout)
    assert d_mm["outcome"] == "REFUTED"
    assert any("femShaMatch=false" in ob for ob in d_mm["open_obligations"])


def test_cli_impact_selective_invalidation_and_fail_closed():
    """Triad 1.0 §9: selective invalidation via `eng-cert impact` + fail-closed on unknown facet."""
    # 1. drawing_designation affects ONLY RKD, NOT FEA solver runs!
    r_doc = _run_cli(
        "impact",
        "--charter", "cases/hx200_flange/charter.json",
        "--manifest", "cases/hx200_flange/manifest_ok.json",
        "--changed", "drawing_designation:HX200.000.000",
        "--json",
    )
    assert r_doc.returncode == 0, r_doc.stderr + r_doc.stdout
    d_doc = json.loads(r_doc.stdout)
    assert d_doc["schema"] == "triad_invalidation.v1"
    assert d_doc["fail_closed_full_invalidation"] is False
    assert d_doc["rerun_checks"]["rkd_packages"] == ["hx200_rkd"]
    assert d_doc["rerun_checks"]["solver_runs"] == []
    assert d_doc["unaffected_count"] >= 8

    # 2. load_case:pressure_2p5MPa affects ONLY pressure_2p5MPa runs/GCI, NOT modal_cover or rkd!
    r_lc = _run_cli(
        "impact",
        "--charter", "cases/hx200_flange/charter.json",
        "--changed", "load_case:pressure_2p5MPa",
        "--json",
    )
    assert r_lc.returncode == 0
    d_lc = json.loads(r_lc.stdout)
    assert d_lc["fail_closed_full_invalidation"] is False
    assert "cover_static_fine" in d_lc["rerun_checks"]["solver_runs"]
    assert "hx200_cover_disp_gci" in d_lc["rerun_checks"]["gci_studies"]
    assert "cover_modal_fine" not in d_lc["rerun_checks"]["solver_runs"]
    assert d_lc["rerun_checks"]["rkd_packages"] == []

    # 3. Unknown facet MUST fail closed and invalidate ALL requirements and checks!
    r_unk = _run_cli(
        "impact",
        "--charter", "cases/hx200_flange/charter.json",
        "--manifest", "cases/hx200_flange/manifest_ok.json",
        "--changed", "unknown_magic_param:xyz",
        "--json",
    )
    assert r_unk.returncode == 0
    d_unk = json.loads(r_unk.stdout)
    assert d_unk["fail_closed_full_invalidation"] is True
    assert d_unk["affected_count"] == d_unk["total_requirements"]
    assert d_unk["unaffected_count"] == 0
    assert "cover_static_fine" in d_unk["rerun_checks"]["solver_runs"]
    assert "hx200_rkd" in d_unk["rerun_checks"]["rkd_packages"]


MECHDFX_SCRIPTS = Path(os.environ.get("MECHDFX_SCRIPTS_DIR", "/home/vladimir/projects/mechdfx-skill/scripts"))
FEMIS_SCRIPTS = Path(os.environ.get("FEMIS_SCRIPTS_DIR", "/home/vladimir/projects/femis-skill/repo/scripts"))


@pytest.mark.skipif(
    not (MECHDFX_SCRIPTS / "triad_contract.py").is_file()
    or not (MECHDFX_SCRIPTS / "ssot_bom_check.py").is_file()
    or not (FEMIS_SCRIPTS / "clearance_evidence.py").is_file(),
    reason="sibling Triad 1.0 repos (mechdfx-skill / femis-skill) absent",
)
def test_triad10_live_mechdfx_femis_engcert_e2e(tmp_path):
    """Live 3-tool Triad 1.0 E2E: MechDfX (OCCT + ssot_bom) + FEMis (clearance_evidence) -> EngCert (Lean 4)."""
    import sys

    for p in (str(MECHDFX_SCRIPTS), str(FEMIS_SCRIPTS)):
        if p not in sys.path:
            sys.path.insert(0, p)
    import clearance_evidence  # type: ignore
    import triad_contract  # type: ignore
    from engcert.step_extractor import sha256_file

    step_path = ROOT / "cases/working_clearance_demo/shield_s1_vessel.step"
    fem_demo_dir = ROOT / "examples/triad_cryo_shield_demo/fem"
    thermo_dat = fem_demo_dir / "thermo_fine.dat"
    thermo_mm = ROOT / "cases/working_clearance_demo/shield_s1_thermo_fine_mesh_manifest.json"
    thermo_med_dat = fem_demo_dir / "thermo_med.dat"
    thermo_med_mm = ROOT / "cases/working_clearance_demo/shield_s1_thermo_med_mesh_manifest.json"
    thermo_coarse_dat = fem_demo_dir / "thermo_coarse.dat"
    thermo_coarse_mm = ROOT / "cases/working_clearance_demo/shield_s1_thermo_coarse_mesh_manifest.json"
    cad_sha = sha256_file(step_path)
    sol_sha = sha256_file(thermo_dat)

    # 1. Live MechDfX OCCT working_clearance_cad.v1 + Live FEMis working_clearance_fem.v1 -> Lean 4 PROVED / INDETERMINATE / REFUTED
    cad_rec = triad_contract.build_working_clearance_cad(
        {
            "clearance_id": "shield_s1_to_vessel_radial",
            "revision": "Rev 1",
            "mode": "cryo_4K_70K",
            "step_path": str(step_path),
            "group_a": ["Shield_S1"],
            "group_b": ["Vacuum_Vessel"],
            "dg_mfg_um": 300,
            "dg_asm_um": 250,
            "provenance": {
                "g_cad_min_um": "measured_cad",
                "dg_mfg_um": "extracted_drawing",
                "dg_asm_um": "confirmed_engineer",
            },
        }
    )
    cad_wc_json = tmp_path / "cad_wc.json"
    cad_wc_json.write_text(json.dumps(cad_rec, indent=2), encoding="utf-8")

    for label, dg_th, u_num, qual, exp_rc, exp_outcome in (
        ("proved", 650, 100, True, 0, "PROVED"),
        ("indeterminate", 650, 200, True, 3, "INDETERMINATE"),
        ("refuted", 900, 100, True, 2, "REFUTED"),
        ("diagnostic", 650, 100, False, 2, "REFUTED"),
    ):
        fem_rec = clearance_evidence.build_working_clearance_fem(
            clearance_id="shield_s1_to_vessel_radial",
            cad_sha256=cad_sha,
            solver_sha256=sol_sha,
            mode="cryo_4K_70K",
            group_a=["Shield_S1"],
            group_b=["Vacuum_Vessel"],
            analysis_kind="thermo_mechanical",
            dg_thermal_um=dg_th,
            dg_mech_um=150,
            u_num_um=u_num,
            uncertainty_kind="gci_bound",
            revision="Rev 1",
            qualified=qual,
            unit_system="SI-m",
            source_nsets={
                "nset_a": "SHIELD_OUTER",
                "nset_b": "VESSEL_INNER",
                "method": "directional",
                "direction": "+x",
            },
        )
        fem_wc_json = tmp_path / f"fem_wc_{label}.json"
        fem_wc_json.write_text(json.dumps(fem_rec, indent=2), encoding="utf-8")
        mf = tmp_path / f"manifest_{label}.json"
        mf.write_text(
            json.dumps(
                {
                    "revision": f"Live E2E {label}",
                    "geometry": {"stepPath": str(step_path)},
                    "runs": [
                        {
                            "runId": "shield_s1_thermo",
                            "mode": "cryo_4K_70K",
                            "unitSystem": "SI_m_kg_s",
                            "path": str(thermo_dat),
                            "meshManifestPath": str(thermo_mm),
                        }
                    ],
                    "gciStudies": [
                        {
                            "studyId": "shield_s1_gci",
                            "mode": "cryo_4K_70K",
                            "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
                            "unitSystem": "SI_m_kg_s",
                            "formalOrder": 2.0,
                            "hValuesMm": [1.0, 2.0, 4.0],
                            "finePath": str(thermo_dat),
                            "medPath": str(thermo_med_dat),
                            "coarsePath": str(thermo_coarse_dat),
                            "meshManifestPath": str(thermo_mm),
                            "medMeshManifestPath": str(thermo_med_mm),
                            "coarseMeshManifestPath": str(thermo_coarse_mm),
                        }
                    ],
                    "rkdPackages": [],
                    "artifacts": [],
                    "externalChecks": [],
                    "workingClearances": [
                        {
                            "clearanceId": "shield_s1_to_vessel_radial",
                            "cadReportPath": str(cad_wc_json),
                            "femReportPath": str(fem_wc_json),
                        }
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        r = _run_cli(
            "audit",
            "--charter", "cases/working_clearance_demo/charter.json",
            "--manifest", str(mf),
            "--json",
        )
        assert r.returncode == exp_rc, f"{label}: rc={r.returncode} stderr={r.stderr} stdout={r.stdout}"
        out = json.loads(r.stdout)
        assert out["outcome"] == exp_outcome
        assert out["kernel_verified"] is True

    # 2. Live MechDfX ssot_bom_check.py (mode-agnostic modes_checked=[]) + QtyKind (discrete/AR/continuous_milli) -> Lean 4 PROVED!
    pkg = {
        "document_header": {
            "designation": "CRYO-S1-001",
            "title": "Shield S1 Assembly",
            "revision": "Rev 1",
        },
        "source_artifacts": {
            "cad_step": {"path": str(step_path), "sha256": cad_sha},
        },
        "cad_parts": [
            {"part_number": "P-VESSEL", "qty": 1, "mass_each_kg": 10.0, "material": "SS304L"},
            {"part_number": "P-RING", "qty": 1, "mass_each_kg": 1.2, "material": "G10"},
            {"part_number": "P-SHIELD", "qty": 1, "mass_each_kg": 3.5, "material": "Cu OFHC"},
        ],
        "bom_items": [
            {"balloon": "1", "part_number": "P-VESSEL", "qty": 1, "mass_each_kg": 10.0, "cad_status": "modeled", "material": "SS304L"},
            {"balloon": "2", "part_number": "P-RING", "qty": 1, "mass_each_kg": 1.2, "cad_status": "modeled", "material": "G10"},
            {"balloon": "3", "part_number": "P-SHIELD", "qty": 1, "mass_each_kg": 3.5, "cad_status": "modeled", "material": "Cu OFHC"},
            {"balloon": "4", "part_number": "CONS-GREASE", "qty": "AR", "uom": "g", "notes": "Thin thermal film", "mass_each_kg": 0.0, "cad_status": "consumable", "material": "Apiezon N"},
            {"balloon": "5", "part_number": "CONS-MLI", "qty": 2.5, "uom": "m2", "mass_each_kg": 0.05, "cad_status": "bulk_consumable", "material": "Aluminized Mylar"},
        ],
        "drawing_callouts": [
            {"balloon": "1", "part_number": "P-VESSEL", "material": "SS304L", "qty": 1},
            {"balloon": "2", "part_number": "P-RING", "material": "G10", "qty": 1},
            {"balloon": "3", "part_number": "P-SHIELD", "material": "Cu OFHC", "qty": 1},
            {"balloon": "4", "part_number": "CONS-GREASE", "material": "Apiezon N", "qty": "AR"},
            {"balloon": "5", "part_number": "CONS-MLI", "material": "Aluminized Mylar", "qty": 2.5},
        ],
        "declared_total_mass_kg": 14.825,
    }
    pkg_json = tmp_path / "ssot_pkg.json"
    pkg_json.write_text(json.dumps(pkg, indent=2), encoding="utf-8")
    r_ssot = subprocess.run(
        ["python3", str(MECHDFX_SCRIPTS / "ssot_bom_check.py"), "--input", str(pkg_json), "--initial-release", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert r_ssot.returncode == 0, r_ssot.stdout + r_ssot.stderr
    ssot_rep_json = tmp_path / "ssot_report.json"
    ssot_rep_json.write_text(r_ssot.stdout, encoding="utf-8")

    ch_rkd = tmp_path / "charter_rkd.json"
    ch_rkd.write_text(
        json.dumps(
            {
                "projectName": "Live W2 SSOT + EngCert E2E",
                "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
                "requiredModes": [
                    {"name": "rkd_release", "kind": "rkd"},
                    {"name": "ssot_gate", "kind": "artifact"},
                ],
                "allowedDetachedParts": [],
                "allowedCollisions": [],
                "requirements": [
                    {
                        "reqId": "RKD-1",
                        "type": "rkdPackage",
                        "mode": "rkd_release",
                        "packageId": "pkg1",
                        "rkdCharter": {
                            "massRollupTolPermille": 10,
                            "requireMaterialOnDraws": True,
                            "requireE4Schematic": False,
                            "allowedStandards": [],
                        },
                    },
                    {
                        "reqId": "EXT-SSOT",
                        "type": "externalCheckPassed",
                        "mode": "ssot_gate",
                        "checkId": "w2_ssot",
                        "expectedOwner": "mechdfx",
                        "expectedScope": "ssot_bom",
                        "allowWarn": False,
                        "requiredItems": ["cad_vs_bom", "mass_rollup", "bom_vs_drawing", "source_artifacts"],
                        "allowedSkipped": ["schematic_vs_bom", "assembly_torques", "fff_baseline_delta"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    mf_rkd = tmp_path / "manifest_rkd.json"
    mf_rkd.write_text(
        json.dumps(
            {
                "revision": "Rev 1",
                "geometry": {"stepPath": str(step_path)},
                "runs": [],
                "gciStudies": [],
                "rkdPackages": [{"packageId": "pkg1", "ssotPackagePath": str(pkg_json)}],
                "artifacts": [],
                "externalChecks": [
                    {"checkId": "w2_ssot", "reportJsonPath": str(ssot_rep_json), "inputPath": str(pkg_json)}
                ],
                "workingClearances": [],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    r_e2e_rkd = _run_cli("audit", "--charter", str(ch_rkd), "--manifest", str(mf_rkd), "--json")
    assert r_e2e_rkd.returncode == 0, r_e2e_rkd.stderr + r_e2e_rkd.stdout
    d_e2e_rkd = json.loads(r_e2e_rkd.stdout)
    assert d_e2e_rkd["verdict"] == "GO"
    assert d_e2e_rkd["outcome"] == "PROVED"
    assert d_e2e_rkd["kernel_verified"] is True

    # 3. Mode-dependent scope (cots_envelope) with empty modes_checked=[] MUST STILL FAIL CLOSED!
    cots_rep = tmp_path / "cots_empty_modes.json"
    cots_rep.write_text(
        json.dumps(
            {
                "status": "PASS",
                "triad_envelope": {
                    "schema": "triad_envelope.v1",
                    "tool": "mechdfx",
                    "tool_version": "0.5.0",
                    "check_type": "cots_envelope",
                    "revision": "Rev 1",
                    "cad_sha256": cad_sha,
                    "input_sha256": sha256_file(pkg_json),
                    "modes_checked": [],
                    "checked_items": ["operating_envelope"],
                    "skipped_checks": [],
                    "open_limitations": [],
                    "status": "PASS",
                },
            }
        ),
        encoding="utf-8",
    )
    ch_cots = tmp_path / "charter_cots.json"
    ch_cots.write_text(
        json.dumps(
            {
                "projectName": "Mode-Dependent Empty Modes Must Fail",
                "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.2},
                "requiredModes": [{"name": "cryo_4K", "kind": "artifact"}],
                "allowedDetachedParts": [],
                "allowedCollisions": [],
                "requirements": [
                    {
                        "reqId": "EXT-COTS",
                        "type": "externalCheckPassed",
                        "mode": "cryo_4K",
                        "checkId": "cots1",
                        "expectedOwner": "mechdfx",
                        "expectedScope": "cots_envelope",
                        "allowWarn": False,
                        "requiredItems": ["operating_envelope"],
                        "allowedSkipped": [],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    mf_cots = tmp_path / "manifest_cots.json"
    mf_cots.write_text(
        json.dumps(
            {
                "revision": "Rev 1",
                "geometry": {"stepPath": str(step_path)},
                "runs": [],
                "gciStudies": [],
                "rkdPackages": [],
                "artifacts": [],
                "externalChecks": [
                    {"checkId": "cots1", "reportJsonPath": str(cots_rep), "inputPath": str(pkg_json)}
                ],
                "workingClearances": [],
            }
        ),
        encoding="utf-8",
    )
    r_cots = _run_cli("audit", "--charter", str(ch_cots), "--manifest", str(mf_cots), "--json")
    assert r_cots.returncode == 2, r_cots.stdout + r_cots.stderr
    assert json.loads(r_cots.stdout)["outcome"] == "REFUTED"
