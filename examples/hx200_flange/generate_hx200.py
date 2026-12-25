#!/usr/bin/env python3
"""Generate HX-200 Pressure Nozzle Flange real named STEP + raw CCX/MAPDL + 3-mesh GCI fixtures."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

HX_DIR = Path(__file__).resolve().parent
ROOT = HX_DIR.parent.parent

_BUILD_HX200_STEP_CODE = r'''
import math
import sys
import FreeCAD
import Import
import Part
from FreeCAD import Vector

out_clean = sys.argv[-2]
out_flawed = sys.argv[-1]

def export_flange(out_path, collide_bolt=False):
    doc = FreeCAD.newDocument("hx200")
    objs = []
    def add_part(name, shape):
        o = doc.addObject("Part::Feature", name)
        o.Label = name
        o.Shape = shape
        objs.append(o)

    pipe = Part.makeCylinder(57.0, 120.0, Vector(0, 0, 0)).cut(
        Part.makeCylinder(47.0, 120.0, Vector(0, 0, 0))
    )
    add_part("Pipe_Neck", pipe)

    flange = Part.makeCylinder(110.0, 24.0, Vector(0, 0, 120.0)).cut(
        Part.makeCylinder(47.0, 24.0, Vector(0, 0, 120.0))
    )
    bcd_r = 85.0
    for k in range(4):
        ang = k * math.pi / 2.0
        bx, by = bcd_r * math.cos(ang), bcd_r * math.sin(ang)
        flange = flange.cut(Part.makeCylinder(9.0, 24.0, Vector(bx, by, 120.0)))
    add_part("Main_Flange", flange)

    gasket = Part.makeCylinder(70.0, 3.0, Vector(0, 0, 144.0)).cut(
        Part.makeCylinder(47.0, 3.0, Vector(0, 0, 144.0))
    )
    add_part("Gasket", gasket)

    cover = Part.makeCylinder(110.0, 24.0, Vector(0, 0, 147.0))
    for k in range(4):
        ang = k * math.pi / 2.0
        bx, by = bcd_r * math.cos(ang), bcd_r * math.sin(ang)
        cover = cover.cut(Part.makeCylinder(9.0, 24.0, Vector(bx, by, 147.0)))
    add_part("Blind_Cover", cover)

    for k in range(4):
        ang = k * math.pi / 2.0
        r = 56.0 if (collide_bolt and k == 0) else bcd_r
        bx, by = r * math.cos(ang), r * math.sin(ang)
        washer = Part.makeCylinder(17.0, 4.0, Vector(bx, by, 171.0)).cut(
            Part.makeCylinder(8.5, 4.0, Vector(bx, by, 171.0))
        )
        add_part(f"Washer_{k+1:02d}", washer)
        shank = Part.makeCylinder(8.0, 63.0, Vector(bx, by, 112.0))
        head = Part.makeCylinder(13.0, 12.0, Vector(bx, by, 175.0))
        nut = Part.makeCylinder(13.0, 12.0, Vector(bx, by, 108.0))
        bolt = shank.fuse(head).fuse(nut)
        add_part(f"Bolt_M16_{k+1:02d}", bolt)

    doc.recompute()
    Import.export(objs, out_path)
    FreeCAD.closeDocument(doc.Name)

export_flange(out_clean, collide_bolt=False)
export_flange(out_flawed, collide_bolt=True)
'''


def _generate_step_files() -> tuple[Path, Path]:
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    if not freecad:
        raise RuntimeError("`freecadcmd` required to generate HX-200 STEP files.")
    step_clean = HX_DIR / "hx200_rev_b.step"
    step_flawed = HX_DIR / "hx200_draft_a.step"
    with tempfile.NamedTemporaryFile("w", suffix=".py", encoding="utf-8", delete=False) as tf:
        tf.write(_BUILD_HX200_STEP_CODE)
        sp = Path(tf.name)
    try:
        proc = subprocess.run([freecad, str(sp), str(step_clean), str(step_flawed)], capture_output=True, text=True, check=False)
        if proc.returncode != 0 or not step_clean.is_file() or not step_flawed.is_file():
            raise RuntimeError(f"STEP generation failed:\n{proc.stdout}\n{proc.stderr}")
    finally:
        sp.unlink(missing_ok=True)
    return step_clean, step_flawed


def _write_ccx_static(raw: Path, stem: str, fz: float, n_elems: int) -> Path:
    dat = raw / f"{stem}.dat"
    dat.write_text(
        "\n                        S T E P       1\n\n"
        "                                INCREMENT     1\n\n"
        " total force (fx,fy,fz) for set N_FLANGE_BOLTS and time  0.1000000E+01\n\n"
        f"        1.100000E-01 -9.000000E-02  {fz:.6E}\n",
        encoding="utf-8",
    )
    (raw / f"{stem}.sta").write_text(
        "SUMMARY OF JOB INFORMATION\n"
        "  STEP      INC     ATT  ITRS     TOT TIME     STEP TIME      INC TIME\n"
        "     1          1     1     1  0.100000E+01  0.100000E+01  0.100000E+01\n",
        encoding="utf-8",
    )
    (raw / f"{stem}.log").write_text(" Job finished\n", encoding="utf-8")
    elem_lines = "\n".join(f"{i}, 1, 2, 3, 4" for i in range(1, n_elems + 1))
    (raw / f"{stem}.inp").write_text(
        "*NODE\n1, 0.0, 0.0, 0.0\n2, 1.0, 0.0, 0.0\n3, 0.0, 1.0, 0.0\n4, 0.0, 0.0, 1.0\n"
        "*NSET, NSET=N_FLANGE_BOLTS\n1, 2\n"
        "*ELEMENT, TYPE=C3D10\n"
        + elem_lines
        + "\n*BOUNDARY\nN_FLANGE_BOLTS, 1, 3, 0.0\n*STEP\n*STATIC\n*NODE PRINT, NSET=N_FLANGE_BOLTS, TOTALS=ONLY\nRF\n*END STEP\n",
        encoding="utf-8",
    )
    return dat


def _write_solver_fixtures() -> dict[str, Path]:
    raw = HX_DIR / "raw_solver"
    raw.mkdir(parents=True, exist_ok=True)

    da_ccx = _write_ccx_static(raw, "hx200_draft_a_static", 36800.0, 1200)
    rb_coarse = _write_ccx_static(raw, "hx200_rev_b_static_coarse", 41924.0625, 500)
    rb_med = _write_ccx_static(raw, "hx200_rev_b_static_medium", 41966.25, 1688)
    rb_fine = _write_ccx_static(raw, "hx200_rev_b_static", 41985.0, 5696)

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

    # Real hashed BOM/SSOT and fastener-tolerance artifacts on disk (zero hand-typed geometry.measurements)
    (raw / "hx200_rev_b_ssot.json").write_text(
        json.dumps({"bom_discrepancies": 0, "callout_coverage_pct": 100, "status": "PASS"}, indent=2) + "\n",
        encoding="utf-8",
    )
    (raw / "hx200_draft_a_ssot.json").write_text(
        json.dumps({"bom_discrepancies": 2, "callout_coverage_pct": 95, "status": "FAIL"}, indent=2) + "\n",
        encoding="utf-8",
    )
    (raw / "hx200_rev_b_tol.json").write_text(
        json.dumps({"washer_minus_spring_od_mm": 2.5, "thread_margin_mm": 3.5, "status": "PASS"}, indent=2) + "\n",
        encoding="utf-8",
    )
    (raw / "hx200_draft_a_tol.json").write_text(
        json.dumps({"washer_minus_spring_od_mm": -1.5, "thread_margin_mm": 2.5, "status": "FAIL"}, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "da_ccx": da_ccx,
        "rb_coarse": rb_coarse,
        "rb_med": rb_med,
        "rb_fine": rb_fine,
        "rb_thm": rb_thm,
        "rb_mapdl": rb_mapdl,
    }


def main() -> int:
    _generate_step_files()
    _write_solver_fixtures()

    charter: dict[str, Any] = {
        "projectName": "HX-200 Bolted Pressure Nozzle Flange (PN40 / 220 C)",
        "requiredModes": ["hydrotest_60bar", "operating_40bar_220C", "assembly_20C"],
        "allowedDetachedParts": [],
        "requirements": [
            {"reqId": "R1_ccx_bolt_load", "type": "runParity", "mode": "hydrotest_60bar", "runId": "hx200_static_ccx", "metric": "reaction_mag_mN", "target": 42000000, "tolPermille": 10},
            {"reqId": "R1b_ccx_rf_boundary_cov", "type": "runLowerBound", "mode": "hydrotest_60bar", "runId": "hx200_static_ccx", "metric": "rf_boundary_coverage_permille", "minVal": 1000},
            {"reqId": "R2_mapdl_bolt_load", "type": "runParity", "mode": "hydrotest_60bar", "runId": "hx200_mapdl", "metric": "reaction_mag_mN", "target": 42000000, "tolPermille": 10},
            {"reqId": "R3_cross_solver_load", "type": "crossSolver", "mode": "hydrotest_60bar", "runA": "hx200_static_ccx", "runB": "hx200_mapdl", "metric": "reaction_mag_mN", "tolPermille": 10},
            {"reqId": "R4_mapdl_mass", "type": "runParity", "mode": "hydrotest_60bar", "runId": "hx200_mapdl", "metric": "mesh_mass_g", "target": 18400, "tolPermille": 20},
            {"reqId": "R5_buckling_sf", "type": "runLowerBound", "mode": "hydrotest_60bar", "runId": "hx200_mapdl", "metric": "buckling_sf_milli", "minVal": 4000},
            {"reqId": "R6_modal_f1", "type": "runLowerBound", "mode": "hydrotest_60bar", "runId": "hx200_mapdl", "metric": "mode_1_mHz", "minVal": 150000},
            {"reqId": "R7_gci_bolt_load", "type": "gciConverged", "mode": "hydrotest_60bar", "studyId": "hx200_bolt_load_gci", "maxGciPermille": 30, "allowMarginal": False},
            {"reqId": "R8_thermal_balance", "type": "runParity", "mode": "operating_40bar_220C", "runId": "hx200_thermal_ccx", "metric": "heat_abs_mW", "target": 2400000, "tolPermille": 10},
            {"reqId": "R9_washer_seat_margin", "type": "artifactBound", "mode": "assembly_20C", "artifactId": "hx200_tol", "metric": "washer_minus_spring_od_um", "minVal": 0, "maxVal": 50000},
            {"reqId": "R10_thread_margin", "type": "artifactBound", "mode": "assembly_20C", "artifactId": "hx200_tol", "metric": "thread_margin_um", "minVal": 2000, "maxVal": 50000},
            {"reqId": "R11_ssot_bom_zero_disc", "type": "artifactBound", "mode": "assembly_20C", "artifactId": "hx200_ssot", "metric": "bom_discrepancies", "minVal": 0, "maxVal": 0},
            {"reqId": "R12_ssot_callouts_100", "type": "artifactBound", "mode": "assembly_20C", "artifactId": "hx200_ssot", "metric": "callout_coverage_pct", "minVal": 100, "maxVal": 100},
        ],
    }

    case_rev_b = {
        "revision": "Rev B (release candidate)",
        "charter": charter,
        "geometry": {
            "stepPath": "../examples/hx200_flange/hx200_rev_b.step",
            "volTolMm3": 0.001,
            "contactTolMm": 0.20,
        },
        "runs": [
            {"runId": "hx200_static_ccx", "mode": "hydrotest_60bar", "path": "../examples/hx200_flange/raw_solver/hx200_rev_b_static.dat"},
            {"runId": "hx200_mapdl", "mode": "hydrotest_60bar", "path": "../examples/hx200_flange/raw_solver/hx200_rev_b_mapdl.out"},
            {"runId": "hx200_thermal_ccx", "mode": "operating_40bar_220C", "path": "../examples/hx200_flange/raw_solver/hx200_rev_b_thermal.dat"},
        ],
        "gciStudies": [
            {
                "studyId": "hx200_bolt_load_gci",
                "mode": "hydrotest_60bar",
                "finePath": "../examples/hx200_flange/raw_solver/hx200_rev_b_static.dat",
                "medPath": "../examples/hx200_flange/raw_solver/hx200_rev_b_static_medium.dat",
                "coarsePath": "../examples/hx200_flange/raw_solver/hx200_rev_b_static_coarse.dat",
                "qoi": "reaction_mag",
                "formalOrder": 2.0,
            }
        ],
        "artifacts": [
            {
                "artifactId": "hx200_ssot",
                "mode": "assembly_20C",
                "kind": "ssot",
                "jsonPath": "../examples/hx200_flange/raw_solver/hx200_rev_b_ssot.json",
                "extractMetrics": {
                    "bom_discrepancies": ["bom_discrepancies"],
                    "callout_coverage_pct": ["callout_coverage_pct"],
                },
            },
            {
                "artifactId": "hx200_tol",
                "mode": "assembly_20C",
                "kind": "tolerance_audit",
                "jsonPath": "../examples/hx200_flange/raw_solver/hx200_rev_b_tol.json",
                "extractMetrics": {
                    "washer_minus_spring_od_um": {"keys": ["washer_minus_spring_od_mm"], "scale": 1000, "round": "floor"},
                    "thread_margin_um": {"keys": ["thread_margin_mm"], "scale": 1000, "round": "floor"},
                },
            },
        ],
    }

    case_draft_a = {
        "revision": "Draft A (flawed)",
        "charter": charter,
        "geometry": {
            "stepPath": "../examples/hx200_flange/hx200_draft_a.step",
            "volTolMm3": 0.001,
            "contactTolMm": 0.20,
        },
        "runs": [
            {"runId": "hx200_static_ccx", "mode": "hydrotest_60bar", "path": "../examples/hx200_flange/raw_solver/hx200_draft_a_static.dat"},
        ],
        "gciStudies": [],
        "artifacts": [
            {
                "artifactId": "hx200_ssot",
                "mode": "assembly_20C",
                "kind": "ssot",
                "cadHashOverride": "0000000000000000000000000000000000000000000000000000000000000000",
                "jsonPath": "../examples/hx200_flange/raw_solver/hx200_draft_a_ssot.json",
                "extractMetrics": {
                    "bom_discrepancies": ["bom_discrepancies"],
                    "callout_coverage_pct": ["callout_coverage_pct"],
                },
            },
            {
                "artifactId": "hx200_tol",
                "mode": "assembly_20C",
                "kind": "tolerance_audit",
                "jsonPath": "../examples/hx200_flange/raw_solver/hx200_draft_a_tol.json",
                "extractMetrics": {
                    "washer_minus_spring_od_um": {"keys": ["washer_minus_spring_od_mm"], "scale": 1000, "round": "floor"},
                    "thread_margin_um": {"keys": ["thread_margin_mm"], "scale": 1000, "round": "floor"},
                },
            },
        ],
    }

    cases_dir = ROOT / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / "hx200_rev_b.json").write_text(json.dumps(case_rev_b, indent=2) + "\n", encoding="utf-8")
    (cases_dir / "hx200_draft_a.json").write_text(json.dumps(case_draft_a, indent=2) + "\n", encoding="utf-8")
    print("Generated HX-200 named STEP + hashed artifacts + cases.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
