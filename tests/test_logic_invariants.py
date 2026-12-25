#!/usr/bin/env python3
"""Randomized property-based logic fuzzer & anti-gaming invariant suite for EngCert.Spec v3.

Never overfits to any single physical domain: generates random domain-agnostic
(Charter, EvidencePackage) pairs, verifies Lean 4 kernel == Python oracle 100%,
and systematically attacks every anti-gaming invariant and exact ±1 boundary.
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
    vol_mm3 = rng.randint(10_000, 500_000)
    rho = rng.choice([2700, 4500, 7850, 8960])
    exact_mass_g = int(round(vol_mm3 * rho / 1_000_000.0))
    load_target = rng.randint(50_000, 5_000_000)
    disp_val = rng.randint(500, 8_000)
    sf_val = rng.randint(3000, 12000)
    allowed_det = [f"Clamp_Ring_{k:02d}" for k in sorted(rng.sample(range(1, 20), rng.randint(0, 2)))]

    run_a = {
        "runId": f"run_a_{seed}",
        "mode": "mode_struct",
        "solver": "SolverAlpha",
        "artifactSha256": f"sha_a_{seed}",
        "cadHash": cad_hash,
        "runCompleted": True,
        "solverErrors": 0,
        "metrics": [
            {"key": "load_mN", "value": load_target},
            {"key": "disp_um", "value": disp_val},
            {"key": "mesh_mass_g", "value": exact_mass_g},
        ],
    }
    run_b = {
        "runId": f"run_b_{seed}",
        "mode": "mode_struct",
        "solver": "SolverBeta",
        "artifactSha256": f"sha_b_{seed}",
        "cadHash": cad_hash,
        "runCompleted": True,
        "solverErrors": 0,
        "metrics": [
            {"key": "load_mN", "value": load_target},
            {"key": "sf_milli", "value": sf_val},
        ],
    }
    gci = {
        "studyId": f"gci_{seed}",
        "mode": "mode_struct",
        "cadHash": cad_hash,
        "fineSha256": f"sha_f_{seed}",
        "medSha256": f"sha_m_{seed}",
        "coarseSha256": f"sha_c_{seed}",
        "r21Milli": rng.randint(1300, 2000),
        "r32Milli": rng.randint(1300, 2000),
        "monotonic": True,
        "converging": True,
        "gciFinePermille": rng.randint(0, 20),
        "status": "pass",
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
        "requiredModes": ["mode_struct", "mode_doc"],
        "allowedDetachedParts": allowed_det,
        "requirements": [
            {"reqId": "Q1_load", "type": "runParity", "mode": "mode_struct", "runId": run_a["runId"], "metric": "load_mN", "target": load_target, "tolPermille": 10},
            {"reqId": "Q2_disp", "type": "runUpperBound", "mode": "mode_struct", "runId": run_a["runId"], "metric": "disp_um", "maxVal": disp_val},
            {"reqId": "Q3_sf", "type": "runLowerBound", "mode": "mode_struct", "runId": run_b["runId"], "metric": "sf_milli", "minVal": sf_val},
            {"reqId": "Q4_step_mass", "type": "stepMassParity", "mode": "mode_struct", "runId": run_a["runId"], "densityKgM3": rho, "tolPermille": 25},
            {"reqId": "Q5_xsolver", "type": "crossSolver", "mode": "mode_struct", "runA": run_a["runId"], "runB": run_b["runId"], "metric": "load_mN", "tolPermille": 10},
            {"reqId": "Q6_gci", "type": "gciConverged", "mode": "mode_struct", "studyId": gci["studyId"], "maxGciPermille": 25, "allowMarginal": False},
            {"reqId": "Q7_cad_gap", "type": "cadLowerBound", "mode": "mode_struct", "metric": "min_wall_um", "minVal": 2000},
            {"reqId": "Q8_art", "type": "artifactBound", "mode": "mode_doc", "artifactId": art["artifactId"], "metric": "err_count", "minVal": 0, "maxVal": 0},
        ],
    }
    evidence = {
        "revision": f"seed_{seed}",
        "cad": {
            "cadHash": cad_hash,
            "totalSolids": rng.randint(1, 50),
            "invalidSolids": 0,
            "collisions": 0,
            "detachedParts": list(allowed_det),
            "totalVolumeMm3": vol_mm3,
            "measurements": [{"key": "min_wall_um", "value": 2000}],
        },
        "runs": [run_a, run_b],
        "gci": [gci],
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


def test_anti_gaming_exploits_all_blocked():
    """Systematically attack every single anti-gaming invariant on a valid bundle."""
    base_ch, base_ev = _gen_valid_bundle(101)
    _assert_lean_matches_python(base_ch, base_ev, expect_go=True)

    exploits: list[tuple[str, Any]] = [
        ("vacuous_charter", lambda c, e: c.update({"requirements": []})),
        ("uncovered_mode", lambda c, e: c["requiredModes"].append("phantom_mode")),
        ("duplicate_req_id", lambda c, e: c["requirements"].append(copy.deepcopy(c["requirements"][0]))),
        ("duplicate_run_id_shadowing", lambda c, e: e["runs"].append(copy.deepcopy(e["runs"][0]))),
        ("duplicate_metric_key", lambda c, e: e["runs"][0]["metrics"].append({"key": "load_mN", "value": 0})),
        ("cross_solver_same_solver", lambda c, e: e["runs"][1].update({"solver": e["runs"][0]["solver"]})),
        ("cross_solver_same_sha", lambda c, e: e["runs"][1].update({"artifactSha256": e["runs"][0]["artifactSha256"]})),
        ("gci_duplicate_hash", lambda c, e: e["gci"][0].update({"medSha256": e["gci"][0]["fineSha256"]})),
        ("gci_marginal_blocked", lambda c, e: e["gci"][0].update({"status": "marginal"})),
        ("unauthorized_detached_part", lambda c, e: e["cad"]["detachedParts"].append("Floating_Ear_M8")),
        ("zero_solids_not_silent", lambda c, e: e["cad"].update({"totalSolids": 0})),
        ("stale_cad_hash_on_run", lambda c, e: e["runs"][0].update({"cadHash": "stale_hash"})),
        ("stale_cad_hash_on_artifact", lambda c, e: e["artifacts"][0].update({"cadHash": "stale_hash"})),
        ("empty_artifact_sha", lambda c, e: e["artifacts"][0].update({"artifactSha256": ""})),
        ("upper_bound_plus_1", lambda c, e: e["runs"][0]["metrics"][1].update({"value": e["runs"][0]["metrics"][1]["value"] + 1})),
        ("lower_bound_minus_1", lambda c, e: e["runs"][1]["metrics"][1].update({"value": e["runs"][1]["metrics"][1]["value"] - 1})),
        ("cad_bound_minus_1", lambda c, e: e["cad"]["measurements"][0].update({"value": 1999})),
        ("step_mass_volume_tampered", lambda c, e: e["cad"].update({"totalVolumeMm3": int(e["cad"]["totalVolumeMm3"] * 0.8)})),
        ("wrong_mode_on_run", lambda c, e: e["runs"][0].update({"mode": "wrong_mode"})),
        ("solver_errors_nonzero", lambda c, e: e["runs"][0].update({"solverErrors": 1})),
    ]

    for name, mutate in exploits:
        ch = copy.deepcopy(base_ch)
        ev = copy.deepcopy(base_ev)
        mutate(ch, ev)
        rep = _assert_lean_matches_python(ch, ev, expect_go=False)
        assert rep["open_obligations"], f"Exploit {name} returned empty diagnostics!"


def test_cross_solver_symmetric_tolerance_no_direction_gaming():
    """Ensure crossSolver cannot pass in one direction and fail in the other."""
    ch, ev = _gen_valid_bundle(202)
    # Set A = 100000, B = 101050 (1.05% > 1.0% tol; asymmetric check could slip at boundary)
    ev["runs"][0]["metrics"][0]["value"] = 100000
    ev["runs"][1]["metrics"][0]["value"] = 101050
    ch["requirements"][0]["target"] = 100500
    ch["requirements"][0]["tolPermille"] = 20  # Q1 passes, only Q5 crossSolver (tol=10) should fail!
    rep = _assert_lean_matches_python(ch, ev, expect_go=False)
    assert any("Q5_xsolver" in ob for ob in rep["open_obligations"])
