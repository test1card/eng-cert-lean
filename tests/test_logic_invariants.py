#!/usr/bin/env python3
"""Randomized property-based logic fuzzer & anti-gaming invariant suite for EngCert v4.1.

Verifies Lean 4 kernel verdict == Python reference oracle 100% across all Core modules
(`Units`, `Physics`, `RkdSsot`) and `EngCert.Spec` v4.1, including typed `ModeSpec`,
strict 64-hex SHA-256 checks, full 3-mesh GCI integrity, non-overlapping submodel mass
domains, tolerance bounds in Charter, and collision truncation checks.
"""
from __future__ import annotations

import copy
import hashlib
import random
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bridge.python_gate import check_package, check_package_outcome
from engcert.pipeline import verify_package


def _hex64(tag: str) -> str:
    return hashlib.sha256(tag.encode("utf-8")).hexdigest()


def _gen_valid_bundle(seed: int) -> tuple[dict[str, Any], dict[str, Any]]:
    rng = random.Random(seed)
    cad_hash = _hex64(f"cad_{seed}_{rng.randrange(10**9)}")
    vol_a = rng.randint(20_000, 150_000)
    vol_b = rng.randint(5_000, 50_000)
    rho_a = rng.choice([2700, 4500, 7850])
    rho_b = rng.choice([8960, 7900])
    exact_mass_g = int(round((vol_a * rho_a + vol_b * rho_b) / 1_000_000.0))
    load_target = rng.randint(50_000, 5_000_000)
    disp_val = rng.randint(500, 8_000)
    sf_val = rng.randint(3000, 12000)
    allowed_det = [f"Clamp_Ring_{k:02d}" for k in sorted(rng.sample(range(1, 20), rng.randint(0, 2)))]
    allowed_col = [{"partA": "Thread_Nut", "partB": "Thread_Stud", "maxVolumeMilliMm3": 5000}]
    unit_sys = rng.choice(["SI_m_kg_s", "MM_N_tonne_s", "MM_N_kg_ms"])

    run_a = {
        "runId": f"run_a_{seed}",
        "mode": "mode_struct",
        "solver": "SolverAlpha",
        "unitSystem": unit_sys,
        "bundleSha256": _hex64(f"bsha_a_{seed}"),
        "primaryFileSha256": _hex64(f"pfsha_a_{seed}"),
        "cadHash": cad_hash,
        "analysisKind": "thermoMechanical",
        "runCompleted": True,
        "solverErrors": 0,
        "metrics": [
            {"key": "reaction_mag_mN", "value": load_target},
            {"key": "max_disp_um", "value": disp_val},
            {"key": "mesh_mass_g", "value": exact_mass_g},
            {"key": "heat_net_mW", "value": 4},
        ],
        "intervals": [
            {
                "metric": "temp_max_K",
                "nominal": 65,
                "halfWidth": 2,
                "uncertaintyKind": "gciBound",
                "provenance": "computedSolver",
            }
        ],
    }
    run_b = {
        "runId": f"run_b_{seed}",
        "mode": "mode_struct",
        "solver": "SolverBeta",
        "unitSystem": unit_sys,
        "bundleSha256": _hex64(f"bsha_b_{seed}"),
        "primaryFileSha256": _hex64(f"pfsha_b_{seed}"),
        "cadHash": cad_hash,
        "analysisKind": "static",
        "runCompleted": True,
        "solverErrors": 0,
        "metrics": [
            {"key": "reaction_mag_mN", "value": load_target},
            {"key": "max_mises_kPa", "value": sf_val},
        ],
    }
    gci = {
        "studyId": f"gci_{seed}",
        "mode": "mode_struct",
        "qoiKey": "max_disp_um",
        "unitSystem": unit_sys,
        "cadHash": cad_hash,
        "medCadHash": cad_hash,
        "coarseCadHash": cad_hash,
        "fineBundleSha256": run_a["bundleSha256"],
        "medBundleSha256": _hex64(f"bsha_m_{seed}"),
        "coarseBundleSha256": _hex64(f"bsha_c_{seed}"),
        "medCompleted": True,
        "medErrors": 0,
        "coarseCompleted": True,
        "coarseErrors": 0,
        "h1Um": 10000,
        "h2Um": 14000,
        "h3Um": 19600,
        "h1Micro": 10_000_000,
        "h2Micro": 14_000_000,
        "h3Micro": 19_600_000,
        "f1Scaled": 105000,
        "f2Scaled": 104000,
        "f3Scaled": 100000,
        "f1Pm": 105_000_000,
        "f2Pm": 104_000_000,
        "f3Pm": 100_000_000,
        "gciFsNum": 125,
        "gciFsDen": 100,
        "gciFinePermille": 4,
        "gciFinePpm": 3969,
        "formalOrderMilli": 2000,
        "status": "pass",
    }
    bom_sha = _hex64(f"bomsha_{seed}")
    rkd_pkg = {
        "packageId": f"rkd_{seed}",
        "packageSha256": _hex64(f"psha_{seed}"),
        "embeddedCadStepSha": cad_hash,
        "revision": "Rev 1",
        "declaredTotalMassMg": 1_255_000,
        "sourceDigests": [
            {"artifactKey": "cad_step", "expectedSha256": cad_hash, "actualSha256": cad_hash},
            {"artifactKey": "bom_csv", "expectedSha256": bom_sha, "actualSha256": bom_sha},
        ],
        "cadParts": [
            {"partNumber": "P-001", "qty": 2, "massEachMg": 500_000, "material": "SS304L"},
            {"partNumber": "P-002", "qty": 1, "massEachMg": 250_000, "material": "Cu-OFHC"},
        ],
        "bomItems": [
            {"partNumber": "P-001", "balloon": "1", "qty": 2, "massEachMg": 500_000, "material": "SS304L", "cadStatus": "modeled"},
            {"partNumber": "P-002", "balloon": "2", "qty": 1, "massEachMg": 250_000, "material": "Cu-OFHC", "cadStatus": "modeled"},
            {"partNumber": "P-003", "balloon": "3", "qty": 1, "massEachMg": 5_000, "material": "Epoxy", "cadStatus": "consumable"},
        ],
        "drawingCallouts": [
            {"balloon": "1", "partNumber": "P-001", "qty": 2, "material": "SS304L"},
            {"balloon": "2", "partNumber": "P-002", "qty": 1, "material": "Cu-OFHC"},
            {"balloon": "3", "partNumber": "P-003", "qty": 1, "material": "Epoxy"},
        ],
        "schematicDesigs": [{"designator": "TE1", "partNumber": "P-003"}],
        "bomDesigs": [{"designator": "TE1", "partNumber": "P-003"}],
        "citedStandards": ["GOST 33259-2015"],
    }
    art = {
        "artifactId": f"art_{seed}",
        "mode": "mode_doc",
        "kind": "audit",
        "artifactSha256": _hex64(f"sha_art_{seed}"),
        "cadHash": cad_hash,
        "metrics": [{"key": "err_count", "value": 0}],
    }

    ext_chk = {
        "checkId": f"mechdfx_ssot_{seed}",
        "ownerTool": "mechdfx",
        "toolVersion": "0.5.0",
        "scope": "ssot_bom",
        "revision": "Rev 1",
        "inputSha256": rkd_pkg["packageSha256"],
        "reportSha256": _hex64(f"rep_{seed}"),
        "cadHash": cad_hash,
        "modesChecked": ["mode_rkd"],
        "checkedItems": ["cad_bom_qty", "mass_rollup"],
        "skippedChecks": [],
        "openLimitations": [],
        "envelopeStatusOk": True,
        "hasAgentAssumption": False,
        "status": "pass",
    }

    gci_clr = {
        "studyId": f"gci_clr_{seed}",
        "mode": "mode_struct",
        "qoiKey": "clearance_closure_x_um:NSET_A:NSET_B",
        "unitSystem": unit_sys,
        "cadHash": cad_hash,
        "medCadHash": cad_hash,
        "coarseCadHash": cad_hash,
        "fineBundleSha256": run_a["bundleSha256"],
        "medBundleSha256": _hex64(f"med_clr_{seed}"),
        "coarseBundleSha256": _hex64(f"coarse_clr_{seed}"),
        "medCompleted": True,
        "medErrors": 0,
        "coarseCompleted": True,
        "coarseErrors": 0,
        "h1Um": 1000,
        "h2Um": 2000,
        "h3Um": 4000,
        "h1Micro": 1_000_000,
        "h2Micro": 2_000_000,
        "h3Micro": 4_000_000,
        "f1Scaled": 484391,
        "f2Scaled": 478976,
        "f3Scaled": 455297,
        "f1Pm": 484_391_200,
        "f2Pm": 478_975_500,
        "f3Pm": 455_296_700,
        "gciFsNum": 125,
        "gciFsDen": 100,
        "gciFinePermille": 5,
        "gciFinePpm": 4145,
        "gciFineAbsUmCeil": 3,
        "formalOrderMilli": 2000,
        "status": "pass",
    }

    wc_rec = {
        "clearanceId": f"wc_{seed}",
        "cad": {
            "clearanceId": f"wc_{seed}",
            "cadSha256": cad_hash,
            "reportSha256": _hex64(f"wccad_{seed}"),
            "groupA": ["Part_A"],
            "groupB": ["Part_B"],
            "gCadMinUm": 2500,
            "dgMfgUm": 350,
            "dgAsmUm": 250,
            "provGCad": "measuredCad",
            "provDgMfg": "extractedDrawing",
            "provDgAsm": "confirmedEngineer",
            "envelopeValid": True,
        },
        "fem": {
            "clearanceId": f"wc_{seed}",
            "cadSha256": cad_hash,
            "solverSha256": run_a["primaryFileSha256"],
            "reportSha256": _hex64(f"wcfem_{seed}"),
            "mode": "mode_struct",
            "groupA": ["Part_A"],
            "groupB": ["Part_B"],
            "analysisKind": "thermoMechanical",
            "sourceNsetA": "NSET_A",
            "sourceNsetB": "NSET_B",
            "sourceMethod": "directional",
            "sourceDirection": "+x",
            "liveDgVerified": True,
            "liveDgUm": 485,
            "dgThermalUm": 650,
            "dgMechUm": 150,
            "uNumUm": 50,
            "uncertaintyKind": "gciBound",
            "provDgThermal": "computedSolver",
            "provDgMech": "computedSolver",
            "provUNum": "computedSolver",
            "femQualified": True,
            "envelopeValid": True,
        },
    }

    charter = {
        "projectName": f"RandomDomain_{seed}",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.20},
        "requiredModes": [
            {"name": "mode_struct", "kind": "physics"},
            {"name": "mode_doc", "kind": "artifact"},
            {"name": "mode_rkd", "kind": "rkd"},
        ],
        "allowedDetachedParts": allowed_det,
        "allowedCollisions": allowed_col,
        "requirements": [
            {"reqId": "Q0_units", "type": "runUnitSystem", "mode": "mode_struct", "runId": run_a["runId"], "expectedUnits": unit_sys},
            {"reqId": "Q1_load", "type": "runParity", "mode": "mode_struct", "runId": run_a["runId"], "metric": "reaction_mag_mN", "target": load_target, "absTol": 0, "relTolPermille": 10},
            {"reqId": "Q1b_zero_balance", "type": "runParity", "mode": "mode_struct", "runId": run_a["runId"], "metric": "heat_net_mW", "target": 0, "absTol": 10, "relTolPermille": 0},
            {"reqId": "Q2_disp", "type": "runUpperBound", "mode": "mode_struct", "runId": run_a["runId"], "metric": "max_disp_um", "maxVal": disp_val},
            {"reqId": "Q3_sf", "type": "runLowerBound", "mode": "mode_struct", "runId": run_b["runId"], "metric": "max_mises_kPa", "minVal": sf_val},
            {
                "reqId": "Q4_submodel_mass",
                "type": "submodelMassParity",
                "mode": "mode_struct",
                "runId": run_a["runId"],
                "parts": [
                    {"partName": "Part_A", "densityKgM3": rho_a},
                    {"partName": "Part_B", "densityKgM3": rho_b},
                ],
                "tolPermille": 25,
            },
            {"reqId": "Q5_xsolver", "type": "crossSolver", "mode": "mode_struct", "runA": run_a["runId"], "runB": run_b["runId"], "metric": "reaction_mag_mN", "absTol": 0, "relTolPermille": 10},
            {
                "reqId": "Q6_gci",
                "type": "gciConverged",
                "mode": "mode_struct",
                "studyId": gci["studyId"],
                "targetRunId": run_a["runId"],
                "qoiKey": "max_disp_um",
                "formalOrderMilli": 2000,
                "maxGciPermille": 25,
                "allowMarginal": False,
            },
            {"reqId": "Q7_cad_gap", "type": "cadLowerBound", "metric": "min_wall_um", "minVal": 2000},
            {
                "reqId": "Q8_rkd",
                "type": "rkdPackage",
                "mode": "mode_rkd",
                "packageId": rkd_pkg["packageId"],
                "rkdCharter": {
                    "massRollupTolPermille": 5,
                    "requireMaterialOnDraws": True,
                    "requireE4Schematic": True,
                    "requireStandardsChecked": True,
                    "allowedStandards": ["GOST 33259-2015", "GOST 7798-70"],
                },
            },
            {"reqId": "Q9_art", "type": "artifactBound", "mode": "mode_doc", "artifactId": art["artifactId"], "metric": "err_count", "minVal": 0, "maxVal": 0},
            {
                "reqId": "Q10_ext_mechdfx",
                "type": "externalCheckPassed",
                "mode": "mode_rkd",
                "checkId": ext_chk["checkId"],
                "expectedOwner": "mechdfx",
                "expectedScope": "ssot_bom",
                "allowWarn": False,
                "requiredItems": ["cad_bom_qty"],
                "allowedSkipped": [],
            },
            {
                "reqId": "Q11_interval_temp",
                "type": "intervalUpperBound",
                "mode": "mode_struct",
                "runId": run_a["runId"],
                "metric": "temp_max_K",
                "limit": 70,
                "allowedUncertaintyKinds": ["gci_bound", "interval_bound"],
            },
            {
                "reqId": "Q12_working_clearance",
                "type": "workingClearance",
                "mode": "mode_struct",
                "clearanceId": wc_rec["clearanceId"],
                "solverRunId": run_a["runId"],
                "gciStudyId": gci_clr["studyId"],
                "nsetA": "NSET_A",
                "nsetB": "NSET_B",
                "closureMode": "directional",
                "direction": "+x",
                "expectedGroupA": ["Part_A"],
                "expectedGroupB": ["Part_B"],
                "gReqUm": 1000,
                "allowedUncertaintyKinds": ["gci_bound", "interval_bound"],
            },
        ],
    }
    evidence = {
        "revision": f"seed_{seed}",
        "cad": {
            "cadHash": cad_hash,
            "volTolMilliMm3": 1,
            "contactTolUm": 200,
            "totalSolids": rng.randint(2, 50),
            "invalidSolids": 0,
            "booleanErrors": 0,
            "reportedCollisionCount": 1,
            "collisions": [{"partA": "Thread_Stud", "partB": "Thread_Nut", "volumeMilliMm3": 4500}],
            "detachedParts": list(allowed_det),
            "totalVolumeMm3": vol_a + vol_b,
            "measurements": [
                {"key": "min_wall_um", "value": 2000},
                {"key": "part_vol_mm3:Part_A", "value": vol_a},
                {"key": "part_vol_mm3:Part_B", "value": vol_b},
            ],
        },
        "runs": [run_a, run_b],
        "gci": [gci, gci_clr],
        "rkdPackages": [rkd_pkg],
        "artifacts": [art],
        "externalChecks": [ext_chk],
        "workingClearances": [wc_rec],
    }
    return charter, evidence


def _assert_lean_matches_python(
    charter: dict[str, Any],
    evidence: dict[str, Any],
    expect_go: bool,
    *,
    expect_outcome: str | None = None,
) -> dict[str, Any]:
    py_outcome, py_errs = check_package_outcome(charter, evidence)
    lean_rep = verify_package(charter, evidence)
    assert lean_rep["kernel_verified"] is True, f"Kernel failed to prove/refute: {lean_rep}"
    assert lean_rep["outcome"] == py_outcome, (
        f"3-valued oracle mismatch! Lean={lean_rep['outcome']} ({lean_rep['open_obligations']}), Python={py_outcome} ({py_errs})"
    )
    if expect_outcome is not None:
        assert lean_rep["outcome"] == expect_outcome, f"Expected {expect_outcome}, got {lean_rep}"
    if expect_go:
        assert lean_rep["verdict"] == "GO", f"Expected GO, got {lean_rep}"
        assert lean_rep["open_obligations"] == []
    else:
        assert lean_rep["verdict"] == "NO-GO", f"Exploit bypassed gate! {lean_rep}"
        assert len(lean_rep["open_obligations"]) > 0
    return lean_rep


@pytest.mark.parametrize("seed", [1, 7, 42])
def test_random_valid_domains_go_and_match_python(seed: int):
    ch, ev = _gen_valid_bundle(seed)
    _assert_lean_matches_python(ch, ev, expect_go=True)


def test_anti_gaming_exploits_all_blocked_v41():
    """Systematically attack every v4.1 invariant (including all Astra P0 kernel fixes)."""
    base_ch, base_ev = _gen_valid_bundle(101)
    _assert_lean_matches_python(base_ch, base_ev, expect_go=True)

    exploits: list[tuple[str, Any]] = [
        ("vacuous_charter", lambda c, e: c.update({"requirements": []})),
        ("physics_mode_cannot_be_covered_by_rkd", lambda c, e: (
            c["requiredModes"].append({"name": "seismic_3g", "kind": "physics"}),
            c["requirements"].append({"reqId": "Q_fake_rkd", "type": "rkdPackage", "mode": "seismic_3g", "packageId": e["rkdPackages"][0]["packageId"], "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": True, "allowedStandards": []}}),
        )),
        ("physics_mode_cannot_be_covered_by_unit_system", lambda c, e: (
            c["requiredModes"].append({"name": "thermal_only", "kind": "physics"}),
            c["requirements"].append({"reqId": "Q_fake_u", "type": "runUnitSystem", "mode": "thermal_only", "runId": e["runs"][0]["runId"], "expectedUnits": e["runs"][0]["unitSystem"]}),
        )),
        ("cad_vol_tol_exceeds_charter", lambda c, e: e["cad"].update({"volTolMilliMm3": 1000})),
        ("cad_boolean_errors_nonzero", lambda c, e: e["cad"].update({"booleanErrors": 1})),
        ("cad_truncated_collisions", lambda c, e: e["cad"].update({"reportedCollisionCount": 2})),
        ("non_hex_cad_hash", lambda c, e: e["cad"].update({"cadHash": "not_a_sha256"})),
        ("gci_unit_system_mismatch", lambda c, e: e["gci"][0].update({"unitSystem": "MM_N_kg_ms" if e["gci"][0]["unitSystem"] != "MM_N_kg_ms" else "SI_m_kg_s"})),
        ("gci_med_not_completed", lambda c, e: e["gci"][0].update({"medCompleted": False})),
        ("gci_coarse_errors_nonzero", lambda c, e: e["gci"][0].update({"coarseErrors": 1})),
        ("gci_med_stale_cad_hash", lambda c, e: e["gci"][0].update({"medCadHash": _hex64("stale")})),
        ("gci_unbound_fine_sha", lambda c, e: e["gci"][0].update({"fineBundleSha256": _hex64("unrelated")})),
        ("gci_tied_f1_f2", lambda c, e: e["gci"][0].update({"f1Scaled": e["gci"][0]["f2Scaled"]})),
        ("gci_diverging_e21_ge_e32", lambda c, e: e["gci"][0].update({"f1Scaled": 110000})),
        ("gci_r21_below_1p3", lambda c, e: e["gci"][0].update({"h2Um": 12900})),
        ("submodel_duplicate_part_double_count", lambda c, e: c["requirements"][5]["parts"].append(copy.deepcopy(c["requirements"][5]["parts"][0]))),
        ("submodel_star_mixed_with_named", lambda c, e: c["requirements"][5]["parts"].append({"partName": "*", "densityKgM3": 7850})),
        ("rkd_file_missing_sentinel_blocked", lambda c, e: e["rkdPackages"][0]["sourceDigests"].append({"artifactKey": "absent.pdf", "expectedSha256": "FILE_MISSING", "actualSha256": "FILE_MISSING"})),
        ("rkd_duplicate_balloon", lambda c, e: e["rkdPackages"][0]["bomItems"][1].update({"balloon": "1"})),
        ("rkd_fabricated_standard", lambda c, e: e["rkdPackages"][0]["citedStandards"].append("GOST 12172-85")),
        ("rkd_empty_material_blocked", lambda c, e: (
            e["rkdPackages"][0]["cadParts"][0].update({"material": ""}),
            e["rkdPackages"][0]["bomItems"][0].update({"material": ""}),
            e["rkdPackages"][0]["drawingCallouts"][0].update({"material": ""}),
        )),
        ("rkd_require_standards_with_empty_allowlist", lambda c, e: c["requirements"][9]["rkdCharter"].update({"requireStandardsChecked": True, "allowedStandards": []})),
        ("gci_zero_f1_rejected", lambda c, e: e["gci"][0].update({"f1Scaled": 0, "f2Scaled": 1000, "f3Scaled": 5000})),
        ("ext_check_missing", lambda c, e: e.update({"externalChecks": []})),
        ("ext_check_fail", lambda c, e: e["externalChecks"][0].update({"status": "fail"})),
        ("ext_check_warn_blocked", lambda c, e: e["externalChecks"][0].update({"status": "warn"})),
        ("ext_check_inconclusive", lambda c, e: e["externalChecks"][0].update({"status": "inconclusive"})),
        ("ext_check_wrong_owner", lambda c, e: e["externalChecks"][0].update({"ownerTool": "other_tool"})),
        ("ext_check_spoofed_scope_dfm", lambda c, e: e["externalChecks"][0].update({"scope": "dfm_inspection"})),
        ("ext_check_skipped_checks", lambda c, e: e["externalChecks"][0].update({"skippedChecks": ["cad_bom_qty"]})),
        ("ext_check_agent_assumption", lambda c, e: e["externalChecks"][0].update({"hasAgentAssumption": True})),
        ("ext_check_envelope_mismatch", lambda c, e: e["externalChecks"][0].update({"envelopeStatusOk": False})),
        ("ext_check_diagnostic_blocked", lambda c, e: e["externalChecks"][0].update({"status": "diagnostic"})),
        ("ext_check_stale_cad_hash", lambda c, e: e["externalChecks"][0].update({"cadHash": _hex64("stale_ext")})),
        ("interval_refuted_74_pm_2", lambda c, e: e["runs"][0]["intervals"][0].update({"nominal": 74})),
        ("interval_wrong_uncertainty_kind", lambda c, e: e["runs"][0]["intervals"][0].update({"uncertaintyKind": "statisticalCi"})),
        ("interval_agent_assumption", lambda c, e: e["runs"][0]["intervals"][0].update({"provenance": "agentAssumption"})),
        ("wc_refuted_gap_violated", lambda c, e: e["workingClearances"][0]["fem"].update({"dgThermalUm": 1000})),
        ("wc_agent_assumption", lambda c, e: e["workingClearances"][0]["cad"].update({"provDgAsm": "agentAssumption"})),
        ("wc_cad_sha_mismatch", lambda c, e: e["workingClearances"][0]["fem"].update({"cadSha256": _hex64("wrong_cad")})),
        ("wc_negative_penalty", lambda c, e: e["workingClearances"][0]["fem"].update({"dgThermalUm": -10})),
        ("wc_diagnostic_fem", lambda c, e: e["workingClearances"][0]["fem"].update({"femQualified": False})),
        ("rkd_modeled_as_required_blocked", lambda c, e: e["rkdPackages"][0]["bomItems"][0].update({"qtyKind": "asRequired", "qty": 0, "arJustification": "uom=ml"})),
        ("ext_check_mode_mismatch", lambda c, e: e["externalChecks"][0].update({"modesChecked": ["wrong_mode"]})),
        ("wc_statistical_ci_forbidden_even_if_listed", lambda c, e: (
            c["requirements"][12].update({"allowedUncertaintyKinds": ["statistical_ci"]}),
            e["workingClearances"][0]["fem"].update({"uncertaintyKind": "statisticalCi"}),
        )),
        ("wc_part_pair_swap_cad_vs_charter", lambda c, e: (
            e["workingClearances"][0]["cad"].update({"groupB": ["Part_C"]}),
            e["workingClearances"][0]["fem"].update({"groupB": ["Part_C"]}),
        )),
        ("wc_part_pair_overlap", lambda c, e: e["workingClearances"][0]["cad"].update({"groupB": ["Part_A"]})),
        ("wc_ghost_part_not_in_step", lambda c, e: (
            c["requirements"][12].update({"expectedGroupB": ["Ghost_Solid"]}),
            e["workingClearances"][0]["cad"].update({"groupB": ["Ghost_Solid"]}),
            e["workingClearances"][0]["fem"].update({"groupB": ["Ghost_Solid"]}),
        )),
        ("wc_modal_swap_blocked", lambda c, e: (
            e["runs"][0].update({"analysisKind": "modal"}),
            e["workingClearances"][0]["fem"].update({"analysisKind": "modal"}),
        )),
        ("wc_static_with_nonzero_thermal_blocked", lambda c, e: (
            e["runs"][0].update({"analysisKind": "static"}),
            e["workingClearances"][0]["fem"].update({"analysisKind": "static", "dgThermalUm": 100}),
        )),
        ("wc_unbound_solver_sha", lambda c, e: e["workingClearances"][0]["fem"].update({"solverSha256": _hex64("other_run")})),
        ("wc_nset_swap_without_dir_flip_q1", lambda c, e: e["workingClearances"][0]["fem"].update({"sourceNsetA": "NSET_B", "sourceNsetB": "NSET_A"})),
        ("wc_dir_flip_without_nset_swap_q1", lambda c, e: e["workingClearances"][0]["fem"].update({"sourceDirection": "-x"})),
        ("wc_u_num_below_live_gci_abs_q2", lambda c, e: e["workingClearances"][0]["fem"].update({"uNumUm": 2})),
        ("wc_gci_wrong_qoi_q2", lambda c, e: e["gci"][1].update({"qoiKey": "max_disp_um"})),
        ("wc_gci_abs_tampered_below_permille_q2", lambda c, e: e["gci"][1].update({"gciFineAbsUmCeil": 1})),
        ("wc_gci_ceil_2_below_primary_f_r3_08", lambda c, e: (
            e["gci"][1].update({"gciFineAbsUmCeil": 2}),
            e["workingClearances"][0]["fem"].update({"uNumUm": 2}),
        )),
        ("wc_neg_f_scaled_r4_08", lambda c, e: (
            e["gci"][1].update({"f1Scaled": -484391, "f2Scaled": -478976, "f3Scaled": -455297, "f1Pm": -484_391_200, "f2Pm": -478_975_500, "f3Pm": -455_296_700}),
            e["workingClearances"][0]["fem"].update({"liveDgUm": 0, "dgThermalUm": 0, "dgMechUm": 0}),
        )),
        ("wc_d7_uneven_ppm4100_r4_09", lambda c, e: (
            e["gci"][1].update({"h3Micro": 4_001_000, "gciFinePpm": 4100, "gciFineAbsUmCeil": 2}),
            e["workingClearances"][0]["fem"].update({"uNumUm": 2}),
        )),
        ("wc_casefold_nsets_r4_11", lambda c, e: (
            c["requirements"][13].update({"nsetA": "nset_a", "nsetB": "NSET_A"}),
            e["workingClearances"][0]["fem"].update({"sourceNsetA": "nset_a", "sourceNsetB": "NSET_A", "uncertaintyKind": "intervalBound"}),
        )),
        ("wc_unicode_ws_nset_r4_11", lambda c, e: (
            c["requirements"][13].update({"nsetA": "\u00a0NSET_A"}),
            e["workingClearances"][0]["fem"].update({"sourceNsetA": "\u00a0NSET_A", "uncertaintyKind": "intervalBound"}),
        )),
        ("wc_boundary_1p0000014_r4_12", lambda c, e: (
            c["requirements"][13].update({"direction": "1.0000014,0,0"}),
            e["workingClearances"][0]["fem"].update({"sourceDirection": "1.0000014,0,0", "uncertaintyKind": "intervalBound"}),
        )),
        ("wc_exponent_normal_r4_12", lambda c, e: (
            c["requirements"][13].update({"direction": "6e-1,8e-1,0"}),
            e["workingClearances"][0]["fem"].update({"sourceDirection": "6e-1,8e-1,0", "uncertaintyKind": "intervalBound"}),
        )),
        ("gci_forged_permille_and_ppm_r5_07", lambda c, e: (
            c["requirements"][7].update({"maxGciPermille": 1}),
            e["gci"][0].update({"gciFinePermille": 1, "gciFinePpm": 1}),
        )),
        ("wc_forged_permille_and_ppm_r5_07", lambda c, e: (
            e["gci"][1].update({"gciFinePermille": 1, "gciFinePpm": 1}),
        )),
        ("wc_e1_less_forged_p4_r5_06", lambda c, e: (
            e["gci"][1].update({
                "h3Um": 3800, "h3Micro": 3_800_000,
                "gciFineAbsUmCeil": 1,
                "pLowerNum": 4, "pLowerDen": 1,
                "r21PowLoNum": 16, "r21PowLoDen": 1,
                "r21PowHiNum": 16, "r21PowHiDen": 1,
                "r32PowHiNum": 130321, "r32PowHiDen": 10000,
            }),
            e["workingClearances"][0]["fem"].update({"uNumUm": 1}),
        )),
        ("wc_live_dg_zero_vs_gci_f1_r3_09", lambda c, e: e["workingClearances"][0]["fem"].update({"liveDgUm": 0})),
        ("wc_live_dg_unverified_r3_09", lambda c, e: e["workingClearances"][0]["fem"].update({"liveDgVerified": False})),
        ("wc_typo_direction_r3_12", lambda c, e: (
            c["requirements"][13].update({"direction": "oops"}),
            e["workingClearances"][0]["fem"].update({"sourceDirection": "oops", "uncertaintyKind": "intervalBound"}),
        )),
        ("wc_bad_method_r3_12", lambda c, e: (
            c["requirements"][13].update({"closureMode": "typo", "direction": ""}),
            e["workingClearances"][0]["fem"].update({"sourceMethod": "typo", "sourceDirection": "", "uncertaintyKind": "intervalBound"}),
        )),
        ("wc_non_unit_normal_r3_12", lambda c, e: (
            c["requirements"][13].update({"direction": "6,8,0"}),
            e["workingClearances"][0]["fem"].update({"sourceDirection": "6,8,0", "uncertaintyKind": "intervalBound"}),
        )),
        ("wc_dg_below_live_dg_q7", lambda c, e: e["workingClearances"][0]["fem"].update({"dgThermalUm": 0, "dgMechUm": 100})),
        ("thermal_metric_on_modal_run_blocked", lambda c, e: e["runs"][0].update({"analysisKind": "modal"})),
        ("unknown_unregistered_metric_blocked_triad12", lambda c, e: (
            e["runs"][0]["metrics"].append({"key": "mystery_widget_42", "value": 10}),
            c["requirements"].append({"reqId": "Q_unk_m", "type": "runUpperBound", "mode": "mode_struct", "runId": e["runs"][0]["runId"], "metric": "mystery_widget_42", "maxVal": 100}),
        )),
        ("rkd_missing_mass_items_blocked_triad12", lambda c, e: e["rkdPackages"][0].update({"missingMassItems": ["bom_items:P-001"]})),
        ("vcrm_unbound_fail_entry_blocked_triad12", lambda c, e: c.update({
            "triadRequirements": [{
                "schema": "triad_requirement.v1",
                "id": "UNBOUND-FAIL-001",
                "statement": "Unbound failing requirement",
                "source_ref": "TZ §1",
                "mode": "mode_struct",
                "target_object": "Part_A",
                "verification_method": "analysis",
                "owner_tool": "femis",
                "criterion": {"metric": "max_disp_um", "op": "<=", "limit": 500.0, "unit": "um"},
                "depends_on": [],
                "analysis_status": "FAIL",
                "experimental_status": "NOT_REQUIRED",
            }]
        })),
        ("vcrm_unbound_pass_entry_blocked_triad12", lambda c, e: c.update({
            "triadRequirements": [{
                "schema": "triad_requirement.v1",
                "id": "UNBOUND-PASS-001",
                "statement": "Unbound passing requirement",
                "source_ref": "TZ §1",
                "mode": "mode_struct",
                "target_object": "Part_A",
                "verification_method": "analysis",
                "owner_tool": "femis",
                "criterion": {"metric": "max_disp_um", "op": "<=", "limit": 500.0, "unit": "um"},
                "depends_on": [],
                "analysis_status": "PASS",
                "experimental_status": "NOT_REQUIRED",
            }]
        })),
        ("vcrm_excluded_without_reason_blocked_triad12", lambda c, e: c.update({
            "triadRequirements": [{
                "schema": "triad_requirement.v1",
                "id": "EXCL-NOREASON-001",
                "statement": "Excluded without reason",
                "source_ref": "TZ §1",
                "mode": "mode_struct",
                "target_object": "Part_A",
                "verification_method": "analysis",
                "owner_tool": "femis",
                "criterion": {"metric": "max_disp_um", "op": "<=", "limit": 500.0, "unit": "um"},
                "depends_on": [],
                "analysis_status": "PENDING",
                "experimental_status": "NOT_REQUIRED",
                "excluded": True,
                "exclusion_reason": "   ",
            }]
        })),
        ("failed_hardware_test_blocks_go", lambda c, e: c["requirements"][0].update({"experimentalStatus": "FAILED"})),
        ("collision_exceeds_allowed_vol", lambda c, e: e["cad"]["collisions"][0].update({"volumeMilliMm3": 5001})),
        ("cross_solver_same_solver", lambda c, e: e["runs"][1].update({"solver": e["runs"][0]["solver"]})),
    ]

    for name, mutate in exploits:
        ch = copy.deepcopy(base_ch)
        ev = copy.deepcopy(base_ev)
        mutate(ch, ev)
        rep = _assert_lean_matches_python(ch, ev, expect_go=False, expect_outcome="REFUTED")
        assert rep["open_obligations"], f"Exploit {name} returned empty diagnostics!"

    # Explicit 3-valued INDETERMINATE checks (69 ± 2 <= 70 and coarse-mesh working clearance u_num=200)
    ch_i1, ev_i1 = copy.deepcopy(base_ch), copy.deepcopy(base_ev)
    ev_i1["runs"][0]["intervals"][0]["nominal"] = 69
    _assert_lean_matches_python(ch_i1, ev_i1, expect_go=False, expect_outcome="INDETERMINATE")

    ch_i2, ev_i2 = copy.deepcopy(base_ch), copy.deepcopy(base_ev)
    ev_i2["workingClearances"][0]["fem"]["uNumUm"] = 200
    _assert_lean_matches_python(ch_i2, ev_i2, expect_go=False, expect_outcome="INDETERMINATE")

    # Positive control (Q1): simultaneous NSET swap + direction inversion MUST still be PROVED
    ch_rn, ev_rn = copy.deepcopy(base_ch), copy.deepcopy(base_ev)
    ev_rn["workingClearances"][0]["fem"].update({"sourceNsetA": "NSET_B", "sourceNsetB": "NSET_A", "sourceDirection": "-x"})
    _assert_lean_matches_python(ch_rn, ev_rn, expect_go=True, expect_outcome="PROVED")

    # Positive control (R3-13 + R5-09 + R5-11): literal ASCII NSET with `*`/`?` + trailing-zero & `-0` unit normal flip -> PROVED
    ch_vec, ev_vec = copy.deepcopy(base_ch), copy.deepcopy(base_ev)
    ch_vec["requirements"][13].update({"nsetA": "NSET*A", "nsetB": "NSET?B", "direction": "0.60,0.80,0.00"})
    ev_vec["gci"][1]["qoiKey"] = "clearance_closure_-0.60,-0.80,-0.00_um:NSET?B:NSET*A"
    ev_vec["workingClearances"][0]["fem"].update({"sourceNsetA": "NSET?B", "sourceNsetB": "NSET*A", "sourceDirection": "-0.6,-0.8,-0"})
    _assert_lean_matches_python(ch_vec, ev_vec, expect_go=True, expect_outcome="PROVED")


def test_500_row_rkd_package_proves_without_timeout():
    """P1 scalability regression: 500-row RKD package MUST verify in Lean 4 without whnf heartbeat timeout!"""
    cad_hash = _hex64("cad_500")
    bom_sha = _hex64("bom_500")
    n = 500
    cad_parts = [
        {"partNumber": f"PN-{i:04d}", "qty": 1, "massEachMg": 1000, "material": "SS304L"}
        for i in range(n)
    ]
    bom_items = [
        {"partNumber": f"PN-{i:04d}", "balloon": str(i + 1), "qty": 1, "massEachMg": 1000, "material": "SS304L", "cadStatus": "modeled"}
        for i in range(n)
    ]
    callouts = [
        {"balloon": str(i + 1), "partNumber": f"PN-{i:04d}", "qty": 1, "material": "SS304L"}
        for i in range(n)
    ]
    desigs = [{"designator": f"TE{i:03d}", "partNumber": f"PN-{i:04d}"} for i in range(50)]
    ch = {
        "projectName": "RKD_500_Row_Scalability",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.20},
        "requiredModes": [{"name": "rkd_mode", "kind": "rkd"}],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": [
            {
                "reqId": "R_500",
                "type": "rkdPackage",
                "mode": "rkd_mode",
                "packageId": "rkd_500",
                "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": True, "allowedStandards": ["ISO 4762"]},
            }
        ],
    }
    ev = {
        "revision": "scale_500",
        "cad": {
            "cadHash": cad_hash,
            "volTolMilliMm3": 1,
            "contactTolUm": 200,
            "totalSolids": 500,
            "invalidSolids": 0,
            "booleanErrors": 0,
            "reportedCollisionCount": 0,
            "collisions": [],
            "detachedParts": [],
            "totalVolumeMm3": 100000,
            "measurements": [],
        },
        "runs": [],
        "gci": [],
        "rkdPackages": [
            {
                "packageId": "rkd_500",
                "packageSha256": _hex64("pkg_500"),
                "embeddedCadStepSha": cad_hash,
                "declaredTotalMassMg": n * 1000,
                "sourceDigests": [
                    {"artifactKey": "cad_step", "expectedSha256": cad_hash, "actualSha256": cad_hash},
                    {"artifactKey": "bom_csv", "expectedSha256": bom_sha, "actualSha256": bom_sha},
                ],
                "cadParts": cad_parts,
                "bomItems": bom_items,
                "drawingCallouts": callouts,
                "schematicDesigs": desigs,
                "bomDesigs": desigs,
                "citedStandards": ["ISO 4762"],
            }
        ],
        "artifacts": [],
    }
    rep = _assert_lean_matches_python(ch, ev, expect_go=True)
    assert rep["lean_elapsed_s"] < 30.0, f"500-row RKD too slow: {rep['lean_elapsed_s']}s"


def test_gci_asymmetric_step_ratio_accepted_when_monotone():
    """P1-3 + R5-06: Asymmetric grids where r21 > r32 (e.g. h=[1000, 3000, 4000], r21=3.0, r32=1.333)
    legitimately have |e21| > |e32| under monotone convergence and MUST NOT be falsely rejected when certified!"""
    ch, ev = _gen_valid_bundle(202)
    # p* = 1.622...; certified lower bound p_lo = 3/2 = 1.5 <= p*:
    # 3^1.5 = 5.19615242..., (4/3)^1.5 = 1.53960071..., G(1.5) = 0.6681 <= e32/e21 = 0.75, GCI_rel(1.5) = 1.1916‰ -> 1192 ppm, 2‰
    ev["gci"][0].update(
        {
            "h1Um": 1000,
            "h2Um": 3000,
            "h3Um": 4000,
            "h1Micro": 1_000_000,
            "h2Micro": 3_000_000,
            "h3Micro": 4_000_000,
            "f1Scaled": 1000,
            "f2Scaled": 1004,
            "f3Scaled": 1007,
            "f1Pm": 1_000_000,
            "f2Pm": 1_004_000,
            "f3Pm": 1_007_000,
            "gciFsNum": 125,
            "gciFsDen": 100,
            "gciFinePermille": 2,
            "gciFinePpm": 1192,
            "pLowerNum": 3,
            "pLowerDen": 2,
            "r21PowLoNum": 5_196_152,
            "r21PowLoDen": 1_000_000,
            "r21PowHiNum": 5_196_153,
            "r21PowHiDen": 1_000_000,
            "r32PowHiNum": 1_539_601,
            "r32PowHiDen": 1_000_000,
            "status": "pass",
        }
    )
    _assert_lean_matches_python(ch, ev, expect_go=True)
