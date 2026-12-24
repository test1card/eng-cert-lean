#!/usr/bin/env python3
"""Generate an independent unseen industrial test case: HX-200 Pressure Nozzle Flange.

Creates realistic raw CalculiX (.dat/.sta/.log) and Ansys MAPDL (.out) solver outputs
for two completely independent revisions (Draft A flawed vs Rev B qualified), extracts
evidence LIVE via FEMis `scripts/extract_solver.py`, and emits JSON bundles for
`bin/eng-cert verify`.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import os

REPO_SCRIPTS = Path(os.environ.get("FEMIS_SCRIPTS_DIR", "/home/vladimir/projects/femis-skill/repo/scripts"))
sys.path.insert(0, str(REPO_SCRIPTS))
import extract_solver  # noqa: E402

HX_DIR = Path(__file__).resolve().parent


def _write_solver_fixtures() -> dict[str, Path]:
    raw = HX_DIR / "raw_solver"
    raw.mkdir(parents=True, exist_ok=True)

    # --- Draft A (FLAWED): missing gasket annulus load (36.8 kN vs 42.0 kN target -> 12.4% err) ---
    da_ccx = raw / "hx200_draft_a_static.dat"
    da_ccx.write_text(
        "\n                        S T E P       1\n\n"
        "                                INCREMENT     1\n\n"
        " total force (fx,fy,fz) for set N_FLANGE_BOLTS and time  0.1000000E+01\n\n"
        "        1.200000E+00 -8.000000E-01  3.680000E+04\n",
        encoding="utf-8",
    )
    (raw / "hx200_draft_a_static.sta").write_text(
        "SUMMARY OF JOB INFORMATION\n"
        "  STEP      INC     ATT  ITRS     TOT TIME     STEP TIME      INC TIME\n"
        "     1          1     1     1  0.100000E+01  0.100000E+01  0.100000E+01\n",
        encoding="utf-8",
    )
    (raw / "hx200_draft_a_static.log").write_text(" Job finished\n", encoding="utf-8")

    # --- Rev B (QUALIFIED): CalculiX static + thermal + Ansys MAPDL cross-check ---
    rb_ccx = raw / "hx200_rev_b_static.dat"
    rb_ccx.write_text(
        "\n                        S T E P       1\n\n"
        "                                INCREMENT     1\n\n"
        " total force (fx,fy,fz) for set N_FLANGE_BOLTS and time  0.1000000E+01\n\n"
        "        1.100000E-01 -9.000000E-02  4.198500E+04\n",
        encoding="utf-8",
    )
    (raw / "hx200_rev_b_static.sta").write_text(
        "SUMMARY OF JOB INFORMATION\n"
        "  STEP      INC     ATT  ITRS     TOT TIME     STEP TIME      INC TIME\n"
        "     1          1     1     1  0.100000E+01  0.100000E+01  0.100000E+01\n",
        encoding="utf-8",
    )
    (raw / "hx200_rev_b_static.log").write_text(" Job finished\n", encoding="utf-8")

    rb_thm = raw / "hx200_rev_b_thermal.dat"
    rb_thm.write_text(
        "\n                        S T E P       1\n\n"
        "                                INCREMENT     1\n\n"
        " total heat generation for set N_COOLANT_WALL and time  0.1000000E+01\n\n"
        "       -2.400000E+03\n",
        encoding="utf-8",
    )
    (raw / "hx200_rev_b_thermal.log").write_text(" Job finished\n", encoding="utf-8")

    rb_mapdl = raw / "hx200_rev_b_mapdl.out"
    rb_mapdl.write_text(
        " |  Ansys MAPDL 2026 R1  Build 26.1  LINUX x64  |\n"
        "   TOTAL MASS =  18.420\n"
        " SUMMATION POINT= 0.0 0.0 0.0\n"
        " *GET  RFX       FROM  FSUM  ITEM=ITEM FX    VALUE=  0.0500\n"
        " *GET  RFY       FROM  FSUM  ITEM=ITEM FY    VALUE= -0.0400\n"
        " *GET  RFZ       FROM  FSUM  ITEM=ITEM FZ    VALUE= -42010.0\n"
        " ANTYPE,BUCKLE\n"
        " *GET  BF        FROM  ACTI  ITEM=SET  FREQ  VALUE=  6.4000\n"
        " *** FREQUENCIES FROM BLOCK LANCZOS ITERATION ***\n"
        "      1    215.40\n"
        "      2    216.10\n"
        "--- M O D E L   S U M M A R Y --------------------------------------------------\n"
        "Title: HX200_Nozzle_Flange_RevB\n"
        "Elements       84200  (all)\n"
        "   Nodes      138450\n"
        "    DOFs      415350\n"
        "Element\n"
        "    Type      Number\n"
        "     187       84200\n"
        " NUMBER OF WARNING MESSAGES ENCOUNTERED=          2\n"
        " NUMBER OF ERROR   MESSAGES ENCOUNTERED=          0\n"
        " |                               RUN COMPLETED                                 |\n",
        encoding="utf-8",
    )
    return {
        "da_ccx": da_ccx,
        "rb_ccx": rb_ccx,
        "rb_thm": rb_thm,
        "rb_mapdl": rb_mapdl,
    }


def main() -> int:
    paths = _write_solver_fixtures()

    charter: dict[str, Any] = {
        "projectName": "HX-200 Bolted Pressure Nozzle Flange (PN40 / 220 C)",
        "requiredModes": ["ambient_20C", "hydrotest_1p5x_60bar", "operating_40bar_220C"],
        "loadTolPermille": 10,
        "massTolPermille": 20,
        "heatTolPermille": 10,
        "reqBucklingSFMilli": 4000,   # >= 4.0x
        "reqModalFreqMHz": 150000,    # >= 150 Hz
        "minThreadMarginUm": 2000,    # >= 2.0 mm
    }

    cad_hash_a = hashlib.sha256(b"HX200_Draft_A_STEP").hexdigest()
    cad_hash_b = hashlib.sha256(b"HX200_Rev_B_STEP").hexdigest()
    stale_hash = hashlib.sha256(b"HX200_Old_Concept_STEP").hexdigest()

    ev_da_ccx = extract_solver.extract_solver_evidence(paths["da_ccx"])
    ev_rb_ccx = extract_solver.extract_solver_evidence(paths["rb_ccx"])
    ev_rb_thm = extract_solver.extract_solver_evidence(paths["rb_thm"])
    ev_rb_mapdl = extract_solver.extract_solver_evidence(paths["rb_mapdl"])

    draft_a = {
        "revision": "Draft A (flawed)",
        "cad": {
            "cadHash": cad_hash_a,
            "totalSolids": 38,
            "invalidSolids": 0,
            "staticCollisions": 1,  # bolt hex head interferes with nozzle neck fillet
            "detachedFragments": 0,
            "joints": [
                {
                    "name": "M16_stud_Belleville_OD31p5",
                    "washerODUm": 30000,   # < 31500 um spring OD!
                    "springODUm": 31500,
                    "washerInnerOverlapUm": 1500,
                    "threadMarginUm": 2500,
                }
            ],
        },
        "modeChecks": [
            {"mode": "ambient_20C", "passed": True, "source": "draft_a_assembly"},
            {"mode": "operating_40bar_220C", "passed": True, "source": "draft_a_thermal"},
            # hydrotest_1p5x_60bar intentionally missing!
        ],
        "femRuns": [
            {
                "caseId": "hx200_draft_a_static_ccx",
                "solver": ev_da_ccx["solver"],
                "artifactSha256": ev_da_ccx["primary_artifact"]["sha256"],
                "cadHash": cad_hash_a,
                "runCompleted": ev_da_ccx["diagnostics"]["run_completed"],
                "solverErrors": ev_da_ccx["diagnostics"]["errors"],
                "singleLayerWallPct": 0,
                "expectedLoadMN": 42000000,
                "measuredLoadMN": int(round(ev_da_ccx["results"]["reactions"][-1]["magnitude"] * 1000)),
                "cadRefMassG": None,
                "meshMassG": 0,
                "expectedHeatMW": None,
                "measuredHeatMW": 0,
            }
        ],
        "minBucklingSFMilli": 4800,
        "minModalFreqMHz": 210000,
        "docs": {
            "cadHash": stale_hash,  # Drawing not re-issued after Draft A edit
            "bomDiscrepancies": 2,
            "forbiddenTokens": 0,
            "calloutCoveragePct": 95,
            "sourceArtifactHashesValid": True,
        },
    }

    rev_b = {
        "revision": "Rev B (release candidate)",
        "cad": {
            "cadHash": cad_hash_b,
            "totalSolids": 46,
            "invalidSolids": 0,
            "staticCollisions": 0,
            "detachedFragments": 0,
            "joints": [
                {
                    "name": "M16_stud_Belleville_OD31p5_hardened_OD34",
                    "washerODUm": 34000,
                    "springODUm": 31500,
                    "washerInnerOverlapUm": 2200,
                    "threadMarginUm": 3500,
                }
            ],
        },
        "modeChecks": [
            {"mode": "ambient_20C", "passed": True, "source": "rev_b_torque_audit"},
            {"mode": "hydrotest_1p5x_60bar", "passed": True, "source": "hx200_rev_b_mapdl.out"},
            {"mode": "operating_40bar_220C", "passed": True, "source": "hx200_rev_b_thermal.dat"},
        ],
        "femRuns": [
            {
                "caseId": "hx200_rev_b_static_ccx",
                "solver": ev_rb_ccx["solver"],
                "artifactSha256": ev_rb_ccx["primary_artifact"]["sha256"],
                "cadHash": cad_hash_b,
                "runCompleted": ev_rb_ccx["diagnostics"]["run_completed"],
                "solverErrors": ev_rb_ccx["diagnostics"]["errors"],
                "singleLayerWallPct": 0,
                "expectedLoadMN": 42000000,
                "measuredLoadMN": int(round(ev_rb_ccx["results"]["reactions"][-1]["magnitude"] * 1000)),
                "cadRefMassG": None,
                "meshMassG": 0,
                "expectedHeatMW": None,
                "measuredHeatMW": 0,
            },
            {
                "caseId": "hx200_rev_b_mapdl_crosscheck",
                "solver": ev_rb_mapdl["solver"],
                "artifactSha256": ev_rb_mapdl["primary_artifact"]["sha256"],
                "cadHash": cad_hash_b,
                "runCompleted": ev_rb_mapdl["diagnostics"]["run_completed"],
                "solverErrors": ev_rb_mapdl["diagnostics"]["errors"],
                "singleLayerWallPct": 0,
                "expectedLoadMN": 42000000,
                "measuredLoadMN": int(round(ev_rb_mapdl["results"]["reactions"][-1]["magnitude"] * 1000)),
                "cadRefMassG": 18400,
                "meshMassG": int(round(ev_rb_mapdl["model"]["total_mass"] * 1000)),
                "expectedHeatMW": None,
                "measuredHeatMW": 0,
            },
            {
                "caseId": "hx200_rev_b_thermal_ccx",
                "solver": ev_rb_thm["solver"],
                "artifactSha256": ev_rb_thm["primary_artifact"]["sha256"],
                "cadHash": cad_hash_b,
                "runCompleted": ev_rb_thm["diagnostics"]["run_completed"],
                "solverErrors": ev_rb_thm["diagnostics"]["errors"],
                "singleLayerWallPct": 0,
                "expectedLoadMN": None,
                "measuredLoadMN": 0,
                "cadRefMassG": None,
                "meshMassG": 0,
                "expectedHeatMW": 2400000,
                "measuredHeatMW": int(round(abs(ev_rb_thm["results"]["heat_flows"][-1]["heat_flow"]) * 1000)),
            },
        ],
        "minBucklingSFMilli": int(round(ev_rb_mapdl["results"]["buckling_factors"][0]["buckling_factor"] * 1000)),
        "minModalFreqMHz": int(round(ev_rb_mapdl["results"]["modes_hz"][0]["freq_hz"] * 1000)),
        "docs": {
            "cadHash": cad_hash_b,
            "bomDiscrepancies": 0,
            "forbiddenTokens": 0,
            "calloutCoveragePct": 100,
            "sourceArtifactHashesValid": True,
        },
    }

    (HX_DIR / "hx200_charter.json").write_text(json.dumps(charter, indent=2) + "\n", encoding="utf-8")
    (HX_DIR / "hx200_draft_a.json").write_text(json.dumps(draft_a, indent=2) + "\n", encoding="utf-8")
    (HX_DIR / "hx200_rev_b.json").write_text(json.dumps(rev_b, indent=2) + "\n", encoding="utf-8")
    print(f"Generated HX-200 unseen industrial assembly fixtures in {HX_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
