#!/usr/bin/env python3
"""Randomized property-based logic fuzzer & anti-gaming invariant suite for EngCert v4.

Tests ALL Core modules (`Units`, `Physics`, `RkdSsot`) and `EngCert.Spec` v4:
  - Generates random domain-agnostic `(Charter, EvidencePackage)` pairs,
  - Verifies Lean 4 kernel verdict == Python reference oracle 100%,
  - Systematically attacks every single v4 invariant (units, multi-material submodel mass,
    raw-data GCI monotonicity/tied/divergent/fine-binding, RKD raw-table bijections & source
    digests & standard whitelist, authorized collision volume caps, zero-balance absOrRel,
    and mode coverage preventing CAD bounds from covering operating modes).
"""
from __future__ import annotations

import copy
import random
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bridge.python_gate import check_package
from engcert.pipeline import verify_package


def _gen_valid_bundle(seed: int) -> tuple[dict[str, Any], dict[str, Any]]:
    rng = random.Random(seed)
    cad_hash = f"cad_{seed:04d}_{rng.randrange(10**9):09d}"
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
        "bundleSha256": f"bsha_a_{seed}",
        "cadHash": cad_hash,
        "runCompleted": True,
        "solverErrors": 0,
        "metrics": [
            {"key": "load_mN", "value": load_target},
            {"key": "disp_um", "value": disp_val},
            {"key": "mesh_mass_g", "value": exact_mass_g},
            {"key": "heat_net_mW", "value": 4},  # near-zero energy balance ±10 mW
        ],
    }
    run_b = {
        "runId": f"run_b_{seed}",
        "mode": "mode_struct",
        "solver": "SolverBeta",
        "unitSystem": unit_sys,
        "bundleSha256": f"bsha_b_{seed}",
        "cadHash": cad_hash,
        "runCompleted": True,
        "solverErrors": 0,
        "metrics": [
            {"key": "load_mN", "value": load_target},
            {"key": "sf_milli", "value": sf_val},
        ],
    }
    # Strictly monotone converging raw GCI data: f3 < f2 < f1 with |f2-f1| < |f3-f2|
    f3 = 100000
    f2 = 104000
    f1 = 105000
    gci = {
        "studyId": f"gci_{seed}",
        "mode": "mode_struct",
        "qoiKey": "disp_um",
        "cadHash": cad_hash,
        "fineBundleSha256": run_a["bundleSha256"],  # cryptographically bound to run_a!
        "medBundleSha256": f"bsha_m_{seed}",
        "coarseBundleSha256": f"bsha_c_{seed}",
        "h1Um": 10000,
        "h2Um": 14000,
        "h3Um": 19600,
        "f1Scaled": f1,
        "f2Scaled": f2,
        "f3Scaled": f3,
        "gciFinePermille": rng.randint(1, 20),
        "formalOrderMilli": 2000,
        "status": "pass",
    }

    rkd_pkg = {
        "packageId": f"rkd_{seed}",
        "packageSha256": f"psha_{seed}",
        "embeddedCadStepSha": cad_hash,
        "declaredTotalMassMg": 1_255_000,  # 2*500g + 1*250g + 1*5g
        "sourceDigests": [
            {"artifactKey": "cad_step", "expectedSha256": cad_hash, "actualSha256": cad_hash},
            {"artifactKey": "bom_csv", "expectedSha256": f"bomsha_{seed}", "actualSha256": f"bomsha_{seed}"},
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
        "schematicDesigs": [
            {"designator": "TE1", "partNumber": "P-003"},
        ],
        "bomDesigs": [
            {"designator": "TE1", "partNumber": "P-003"},
        ],
        "citedStandards": ["GOST 33259-2015"],
    }

    art = {
        "artifactId": f"art_{seed}",
        "mode": "mode_doc",
        "kind": "audit",
        "artifactSha256": f"sha_art_{seed}",
        "cadHash": cad_hash,
        "metrics": [{"key": "err_count", "value": 0}],
    }

    charter = {
        "projectName": f"RandomDomain_{seed}",
        "requiredModes": ["mode_struct", "mode_doc", "mode_rkd"],
        "allowedDetachedParts": allowed_det,
        "allowedCollisions": allowed_col,
        "requirements": [
            {"reqId": "Q0_units", "type": "runUnitSystem", "mode": "mode_struct", "runId": run_a["runId"], "expectedUnits": unit_sys},
            {"reqId": "Q1_load", "type": "runParity", "mode": "mode_struct", "runId": run_a["runId"], "metric": "load_mN", "target": load_target, "absTol": 0, "relTolPermille": 10},
            {"reqId": "Q1b_zero_balance", "type": "runParity", "mode": "mode_struct", "runId": run_a["runId"], "metric": "heat_net_mW", "target": 0, "absTol": 10, "relTolPermille": 0},
            {"reqId": "Q2_disp", "type": "runUpperBound", "mode": "mode_struct", "runId": run_a["runId"], "metric": "disp_um", "maxVal": disp_val},
            {"reqId": "Q3_sf", "type": "runLowerBound", "mode": "mode_struct", "runId": run_b["runId"], "metric": "sf_milli", "minVal": sf_val},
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
            {"reqId": "Q5_xsolver", "type": "crossSolver", "mode": "mode_struct", "runA": run_a["runId"], "runB": run_b["runId"], "metric": "load_mN", "absTol": 0, "relTolPermille": 10},
            {
                "reqId": "Q6_gci",
                "type": "gciConverged",
                "mode": "mode_struct",
                "studyId": gci["studyId"],
                "targetRunId": run_a["runId"],
                "qoiKey": "disp_um",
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
                    "allowedStandards": ["GOST 33259-2015", "GOST 7798-70"],
                },
            },
            {"reqId": "Q9_art", "type": "artifactBound", "mode": "mode_doc", "artifactId": art["artifactId"], "metric": "err_count", "minVal": 0, "maxVal": 0},
        ],
    }
    evidence = {
        "revision": f"seed_{seed}",
        "cad": {
            "cadHash": cad_hash,
            "totalSolids": rng.randint(2, 50),
            "invalidSolids": 0,
            "collisions": [{"partA": "Thread_Stud", "partB": "Thread_Nut", "volumeMilliMm3": 4500}],  # reversed order, <= 5000!
            "detachedParts": list(allowed_det),
            "totalVolumeMm3": vol_a + vol_b,
            "measurements": [
                {"key": "min_wall_um", "value": 2000},
                {"key": "part_vol_mm3:Part_A", "value": vol_a},
                {"key": "part_vol_mm3:Part_B", "value": vol_b},
            ],
        },
        "runs": [run_a, run_b],
        "gci": [gci],
        "rkdPackages": [rkd_pkg],
        "artifacts": [art],
    }
    return charter, evidence


def _assert_lean_matches_python(charter: dict[str, Any], evidence: dict[str, Any], expect_go: bool) -> dict[str, Any]:
    py_errs = check_package(charter, evidence)
    lean_rep = verify_package(charter, evidence)
    assert lean_rep["kernel_verified"] is True, f"Kernel failed to prove/refute: {lean_rep}"
    assert (lean_rep["verdict"] == "GO") == (len(py_errs) == 0), (
        f"Oracle mismatch! Lean={lean_rep['verdict']} ({lean_rep['open_obligations']}), Python={py_errs}"
    )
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


def test_anti_gaming_exploits_all_blocked_v4():
    """Systematically attack every single v4 invariant across Core.{Units,Physics,RkdSsot} + Spec."""
    base_ch, base_ev = _gen_valid_bundle(101)
    _assert_lean_matches_python(base_ch, base_ev, expect_go=True)

    exploits: list[tuple[str, Any]] = [
        ("vacuous_charter", lambda c, e: c.update({"requirements": []})),
        ("uncovered_mode", lambda c, e: c["requiredModes"].append("phantom_mode")),
        ("cad_bound_cannot_cover_mode", lambda c, e: c.update({"requiredModes": c["requiredModes"] + ["cad_only"], "requirements": c["requirements"] + [{"reqId": "Q_fake", "type": "cadLowerBound", "metric": "min_wall_um", "minVal": 1}]})),
        ("duplicate_req_id", lambda c, e: c["requirements"].append(copy.deepcopy(c["requirements"][0]))),
        ("duplicate_run_id", lambda c, e: e["runs"].append(copy.deepcopy(e["runs"][0]))),
        ("duplicate_metric_key", lambda c, e: e["runs"][0]["metrics"].append({"key": "load_mN", "value": 0})),
        ("wrong_unit_system", lambda c, e: e["runs"][0].update({"unitSystem": "MM_N_kg_ms" if e["runs"][0]["unitSystem"] != "MM_N_kg_ms" else "SI_m_kg_s"})),
        ("zero_balance_exceeds_abs_tol", lambda c, e: e["runs"][0]["metrics"][3].update({"value": 11})),
        ("cross_solver_same_solver", lambda c, e: e["runs"][1].update({"solver": e["runs"][0]["solver"]})),
        ("cross_solver_same_bundle_sha", lambda c, e: e["runs"][1].update({"bundleSha256": e["runs"][0]["bundleSha256"]})),
        ("gci_unbound_fine_sha", lambda c, e: e["gci"][0].update({"fineBundleSha256": "unrelated_fine_sha"})),
        ("gci_tied_f1_f2", lambda c, e: e["gci"][0].update({"f1Scaled": e["gci"][0]["f2Scaled"]})),
        ("gci_diverging_e21_ge_e32", lambda c, e: e["gci"][0].update({"f1Scaled": 110000})),
        ("gci_oscillatory", lambda c, e: e["gci"][0].update({"f1Scaled": 103000})),
        ("gci_r21_below_1p3", lambda c, e: e["gci"][0].update({"h2Um": 12900})),
        ("gci_wrong_qoi_key", lambda c, e: e["gci"][0].update({"qoiKey": "other_qoi"})),
        ("gci_wrong_formal_order", lambda c, e: e["gci"][0].update({"formalOrderMilli": 1000})),
        ("gci_marginal_blocked", lambda c, e: e["gci"][0].update({"status": "marginal"})),
        ("collision_exceeds_allowed_vol", lambda c, e: e["cad"]["collisions"][0].update({"volumeMilliMm3": 5001})),
        ("unauthorized_collision_pair", lambda c, e: e["cad"]["collisions"].append({"partA": "Pipe", "partB": "Bolt", "volumeMilliMm3": 10})),
        ("unauthorized_detached_part", lambda c, e: e["cad"]["detachedParts"].append("Floating_Ear_M8")),
        ("invalid_solids_nonzero", lambda c, e: e["cad"].update({"invalidSolids": 1})),
        ("submodel_part_volume_tampered", lambda c, e: e["cad"]["measurements"][1].update({"value": int(e["cad"]["measurements"][1]["value"] * 0.7)})),
        ("stale_cad_hash_on_run", lambda c, e: e["runs"][0].update({"cadHash": "stale_hash"})),
        ("rkd_tampered_source_digest", lambda c, e: e["rkdPackages"][0]["sourceDigests"][1].update({"actualSha256": "deadbeef"})),
        ("rkd_cad_bom_qty_mismatch", lambda c, e: e["rkdPackages"][0]["bomItems"][0].update({"qty": 3})),
        ("rkd_ghost_drawing_callout", lambda c, e: e["rkdPackages"][0]["drawingCallouts"].append({"balloon": "99", "partNumber": "GHOST", "qty": 1, "material": "Air"})),
        ("rkd_schematic_orphan_designator", lambda c, e: e["rkdPackages"][0]["schematicDesigs"].append({"designator": "TE2", "partNumber": "P-003"})),
        ("rkd_mass_rollup_mismatch", lambda c, e: e["rkdPackages"][0].update({"declaredTotalMassMg": 900_000})),
        ("rkd_fabricated_standard", lambda c, e: e["rkdPackages"][0]["citedStandards"].append("GOST 12172-85")),
    ]

    for name, mutate in exploits:
        ch = copy.deepcopy(base_ch)
        ev = copy.deepcopy(base_ev)
        mutate(ch, ev)
        rep = _assert_lean_matches_python(ch, ev, expect_go=False)
        assert rep["open_obligations"], f"Exploit {name} returned empty diagnostics!"


def test_cross_solver_symmetric_tolerance_no_direction_gaming():
    ch, ev = _gen_valid_bundle(202)
    ev["runs"][0]["metrics"][0]["value"] = 100000
    ev["runs"][1]["metrics"][0]["value"] = 101050
    ch["requirements"][1]["target"] = 100500
    ch["requirements"][1]["relTolPermille"] = 20
    rep = _assert_lean_matches_python(ch, ev, expect_go=False)
    assert any("Q5_xsolver" in ob for ob in rep["open_obligations"])
