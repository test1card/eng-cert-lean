#!/usr/bin/env python3
"""Unit & integration tests for Triad 1.0 unified requirements (`triad_requirement.v1`),
completeness warnings, and selective invalidation (`triad_invalidation.v1`)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engcert.invalidation import compute_invalidation_impact
from engcert.requirements import (
    build_engineering_summary,
    compute_completeness_warnings,
    export_charter_to_triad_requirements,
    map_triad_requirement_to_charter_req,
    validate_triad_charter_alignment,
    validate_triad_requirement,
)


def _sample_treq() -> dict:
    return {
        "schema": "triad_requirement.v1",
        "id": "TH-014",
        "statement": "Stage 1 flange temperature <= 70 K under 17 W load",
        "source_ref": "TZ section 4.3",
        "mode": "cryo_4K_70K",
        "load_spec": "17 W radiative heat load on S1",
        "target_object": "Flange S1 (KTI2.003.001)",
        "verification_method": "analysis+test",
        "owner_tool": "femis",
        "criterion": {"metric": "temp_max_K", "op": "<=", "limit": 70.0, "unit": "K"},
        "depends_on": ["material:S1", "wall_thickness:S1", "load_case:cryo_17W", "temp_limit:S1"],
        "analysis_status": "PROVED",
        "experimental_status": "PENDING_HARDWARE",
    }


def test_triad_requirement_validation_and_mapping():
    treq = validate_triad_requirement(_sample_treq())
    assert treq["id"] == "TH-014"

    # Map to Lean intervalUpperBound requirement
    ch_req = map_triad_requirement_to_charter_req(
        treq,
        binding={"runId": "s1_flange_thermal", "interval": True, "allowedUncertaintyKinds": ["gci_bound"]},
    )
    assert ch_req is not None
    assert ch_req["type"] == "intervalUpperBound"
    assert ch_req["metric"] == "max_temp_mK"
    assert ch_req["limit"] == 70000
    assert ch_req["allowedUncertaintyKinds"] == ["gci_bound"]
    assert "material:S1" in ch_req["dependsOn"]

    # Reject bad schema / invalid owner_tool / NaN limit
    bad = _sample_treq()
    bad["schema"] = "wrong.v1"
    with pytest.raises(ValueError, match="schema"):
        validate_triad_requirement(bad)

    bad2 = _sample_treq()
    bad2["owner_tool"] = "unknown_tool"
    with pytest.raises(ValueError, match="owner_tool"):
        validate_triad_requirement(bad2)


def test_completeness_warnings_thermal_heat_without_temp():
    charter_heat_only = {
        "projectName": "Cryo_Test",
        "requiredModes": [{"name": "cryo_4K_70K", "kind": "physics"}],
        "requirements": [
            {"reqId": "R1", "type": "runParity", "mode": "cryo_4K_70K", "runId": "th", "metric": "heat_abs_mW", "target": 17000, "absTol": 0, "relTolPermille": 10}
        ],
    }
    ws = compute_completeness_warnings(charter_heat_only)
    assert any(w["code"] == "THERMAL_MODE_MISSING_TEMP_BOUND" and w["mode"] == "cryo_4K_70K" for w in ws)

    # Adding gciConverged on max_temp_mK alone MUST NOT suppress the missing temperature bound warning!
    charter_with_gci_only = dict(charter_heat_only)
    charter_with_gci_only["requirements"] = list(charter_heat_only["requirements"]) + [
        {"reqId": "R_GCI", "type": "gciConverged", "mode": "cryo_4K_70K", "studyId": "g1", "targetRunId": "th", "qoiKey": "max_temp_mK", "formalOrderMilli": 2000, "maxGciPermille": 25, "allowMarginal": False}
    ]
    ws_gci = compute_completeness_warnings(charter_with_gci_only)
    assert any(w["code"] == "THERMAL_MODE_MISSING_TEMP_BOUND" for w in ws_gci)

    # Adding a real temperature bound clears the thermal completeness warning
    charter_with_temp = dict(charter_heat_only)
    charter_with_temp["requirements"] = list(charter_heat_only["requirements"]) + [
        {"reqId": "R2", "type": "intervalUpperBound", "mode": "cryo_4K_70K", "runId": "th", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound"]}
    ]
    ws2 = compute_completeness_warnings(charter_with_temp)
    assert not any(w["code"] == "THERMAL_MODE_MISSING_TEMP_BOUND" for w in ws2)


def test_export_charter_to_triad_requirements_never_emits_approved():
    charter = {
        "projectName": "Demo",
        "triadRequirements": [_sample_treq()],
        "requirements": [
            {"reqId": "TH-014", "type": "intervalUpperBound", "mode": "cryo_4K_70K", "runId": "th", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound"]}
        ],
    }
    exported = export_charter_to_triad_requirements(
        charter, report={"outcome": "PROVED", "kernel_verified": True, "open_obligations": []}
    )
    assert len(exported) == 1
    assert exported[0]["analysis_status"] == "PROVED"
    assert exported[0]["experimental_status"] == "PENDING_HARDWARE"
    assert exported[0]["analysis_status"] != "APPROVED"

    # P0-8: timeout (kernel_verified=False) MUST report confirmed_requirements=0 and NEVER export PROVED!
    timeout_rep = {"outcome": "INDETERMINATE", "kernel_verified": False, "open_obligations": ["[LEAN/TIMEOUT]"]}
    exp_to = export_charter_to_triad_requirements(charter, report=timeout_rep)
    assert exp_to[0]["analysis_status"] == "INDETERMINATE"
    esum = build_engineering_summary(charter, timeout_rep)
    assert esum["confirmed_requirements"] == 0

    # P0-8: semantic drift between triadRequirement (limit=70 K) and Charter (limit=80 K) MUST fail closed!
    drifted = dict(charter)
    drifted["requirements"] = [
        {"reqId": "TH-014", "type": "intervalUpperBound", "mode": "cryo_4K_70K", "runId": "th", "metric": "max_temp_mK", "limit": 80000, "allowedUncertaintyKinds": ["gci_bound"]}
    ]
    with pytest.raises(ValueError, match="Semantic mismatch"):
        validate_triad_charter_alignment(drifted["triadRequirements"], drifted["requirements"])

    # P1: experimentalStatus="APPROVED" on Charter requirement MUST be rejected!
    bad_exp_ch = {
        "projectName": "BadExp",
        "requirements": [{"reqId": "R1", "type": "runUpperBound", "mode": "m", "runId": "r", "metric": "x", "maxVal": 10, "experimentalStatus": "APPROVED"}],
    }
    with pytest.raises(ValueError, match="Invalid experimentalStatus"):
        export_charter_to_triad_requirements(bad_exp_ch)


def test_selective_invalidation_all_facets_and_fail_closed():
    charter = {
        "projectName": "Cryo_Assembly",
        "requirements": [
            {"reqId": "R_STATIC", "type": "runUpperBound", "mode": "vacuum_1bar", "runId": "vessel_static", "metric": "max_mises_kPa", "maxVal": 150000, "dependsOn": ["material:vessel", "wall_thickness:vessel", "load_case:vacuum_1bar"]},
            {"reqId": "R_TEMP", "type": "intervalUpperBound", "mode": "cryo_4K_70K", "runId": "s1_thermal", "metric": "max_temp_mK", "limit": 70000, "allowedUncertaintyKinds": ["gci_bound"], "dependsOn": ["material:S1", "load_case:cryo_17W", "temp_limit:S1"]},
            {"reqId": "R_TEMP_GCI", "type": "gciConverged", "mode": "cryo_4K_70K", "studyId": "s1_th_gci", "targetRunId": "s1_thermal", "qoiKey": "max_temp_mK", "formalOrderMilli": 2000, "maxGciPermille": 25, "allowMarginal": False},
            {"reqId": "R_BOLT_M4", "type": "runUpperBound", "mode": "preload", "runId": "bolt_M4_preload", "metric": "max_mises_kPa", "maxVal": 200000},
            {"reqId": "R_CLR", "type": "workingClearance", "mode": "cryo_4K_70K", "clearanceId": "s1_gap", "gReqUm": 1000, "allowedUncertaintyKinds": ["gci_bound"], "dependsOn": ["material:S1", "wall_thickness:S1"]},
            {"reqId": "R_RKD", "type": "rkdPackage", "mode": "rkd", "packageId": "pkg_rkd", "rkdCharter": {}},
            {"reqId": "R_COTS", "type": "externalCheckPassed", "mode": "art", "checkId": "cots_chk", "expectedOwner": "mechdfx", "expectedScope": "cots_envelope", "allowWarn": False, "dependsOn": ["temp_limit:S1"]},
            {"reqId": "R_TORQUE", "type": "externalCheckPassed", "mode": "art", "checkId": "tol_chk", "expectedOwner": "mechdfx", "expectedScope": "tolerance_bearing", "allowWarn": False},
            {"reqId": "R_HOT_EXT", "type": "externalCheckPassed", "mode": "hot", "checkId": "hot_solver_ext", "expectedOwner": "femis", "expectedScope": "solver_evidence", "allowWarn": False},
        ],
    }

    # 1. temp_limit:S1 -> reverify_only on R_TEMP, AND rerun_and_reverify on dependent cots_chk (P0-9)!
    imp_tl = compute_invalidation_impact(charter, ["temp_limit:S1"])
    assert not imp_tl["fail_closed_full_invalidation"]
    assert "R_TEMP" in imp_tl["reverify_only_requirements"]
    assert "cots_chk" in imp_tl["rerun_checks"]["external_checks"]
    assert "s1_thermal" not in imp_tl["rerun_checks"]["solver_runs"]
    assert "R_STATIC" in imp_tl["unaffected_requirements"]

    # 2. sensor_pn:PT100 -> RKD + COTS only, zero solver re-runs!
    imp_sp = compute_invalidation_impact(charter, ["sensor_pn:PT100"])
    assert not imp_sp["fail_closed_full_invalidation"]
    assert imp_sp["rerun_checks"]["rkd_packages"] == ["pkg_rkd"]
    assert imp_sp["rerun_checks"]["external_checks"] == ["cots_chk"]
    assert imp_sp["rerun_checks"]["solver_runs"] == []

    # 3. torque:M4 -> tolerance_bearing + RKD + working_clearance + bolt_M4_preload (P0-9), NOT vessel_static!
    imp_tq = compute_invalidation_impact(charter, ["torque:M4"])
    assert not imp_tq["fail_closed_full_invalidation"]
    assert "tol_chk" in imp_tq["rerun_checks"]["external_checks"]
    assert "s1_gap" in imp_tq["rerun_checks"]["working_clearances"]
    assert "bolt_M4_preload" in imp_tq["rerun_checks"]["solver_runs"]
    assert "R_STATIC" in imp_tq["unaffected_requirements"]

    # 4. material:S1 -> transitively invalidates s1_th_gci bound to s1_thermal (P0-9), while keeping vessel_static unaffected!
    imp_mat = compute_invalidation_impact(charter, ["material:S1"])
    assert not imp_mat["fail_closed_full_invalidation"]
    assert "s1_thermal" in imp_mat["rerun_checks"]["solver_runs"]
    assert "s1_th_gci" in imp_mat["rerun_checks"]["gci_studies"]
    assert "s1_gap" in imp_mat["rerun_checks"]["working_clearances"]
    assert "vessel_static" not in imp_mat["rerun_checks"]["solver_runs"]

    # 5. load_case:hot -> invalidates external solver_evidence check of mode hot (P0-9)!
    imp_hot = compute_invalidation_impact(charter, ["load_case:hot"])
    assert not imp_hot["fail_closed_full_invalidation"]
    assert "hot_solver_ext" in imp_hot["rerun_checks"]["external_checks"]

    # 6. Unknown facet -> FAIL CLOSED full invalidation!
    imp_unk = compute_invalidation_impact(charter, ["bolt_coating:silver"])
    assert imp_unk["fail_closed_full_invalidation"] is True
    assert imp_unk["affected_count"] == len(charter["requirements"])
    assert imp_unk["unaffected_count"] == 0

    # 7. Unmapped known facet matching ZERO requirements (e.g. sensor_pn on clearance-only charter) -> FAIL CLOSED (P0-9)!
    clr_only = {"projectName": "ClrOnly", "requirements": [charter["requirements"][4]]}
    imp_zero = compute_invalidation_impact(clr_only, ["sensor_pn:UNMAPPED"])
    assert imp_zero["fail_closed_full_invalidation"] is True
    assert imp_zero["affected_count"] == 1

    # 8. Unknown load_case target -> FAIL CLOSED full invalidation!
    imp_bad_lc = compute_invalidation_impact(charter, ["load_case:nonexistent_99g"])
    assert imp_bad_lc["fail_closed_full_invalidation"] is True
    assert imp_bad_lc["affected_count"] == len(charter["requirements"])


def test_triad11_experimental_status_failed_and_wc_solver_run_invalidation():
    """Triad 1.1 Hole #3 & solverRunId invalidation closure."""
    treq_fail = _sample_treq()
    treq_fail["experimental_status"] = "FAILED"
    assert validate_triad_requirement(treq_fail)["experimental_status"] == "FAILED"

    ch_fail = {
        "projectName": "Cryo_HW_Fail",
        "triadRequirements": [treq_fail],
        "requirements": [
            {
                "reqId": "TH-014",
                "type": "intervalUpperBound",
                "mode": "cryo_4K_70K",
                "runId": "s1_thermal",
                "metric": "max_temp_mK",
                "limit": 70000,
                "allowedUncertaintyKinds": ["gci_bound"],
            },
            {
                "reqId": "CLR-001",
                "type": "workingClearance",
                "mode": "cryo_4K_70K",
                "clearanceId": "s1_gap",
                "solverRunId": "s1_thermal",
                "expectedGroupA": ["Shield_S1"],
                "expectedGroupB": ["Vacuum_Vessel"],
                "gReqUm": 1000,
                "allowedUncertaintyKinds": ["gci_bound"],
                "experimentalStatus": "FAIL",
            },
        ],
    }
    ws = compute_completeness_warnings(ch_fail)
    err_ws = [w for w in ws if w["code"] == "EXPERIMENTAL_VERIFICATION_FAILED"]
    assert len(err_ws) == 2
    assert all(w["severity"] == "ERROR" for w in err_ws)
    assert {w["requirement_id"] for w in err_ws} == {"TH-014", "CLR-001"}

    # Changing material:S1 on TH-014 transitively invalidates CLR-001 via solverRunId == s1_thermal!
    imp = compute_invalidation_impact(ch_fail, ["material:S1"])
    assert not imp["fail_closed_full_invalidation"]
    assert "s1_thermal" in imp["rerun_checks"]["solver_runs"]
    assert "s1_gap" in imp["rerun_checks"]["working_clearances"]
