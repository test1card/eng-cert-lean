#!/usr/bin/env python3
"""Independent non-cryostat mechanical domain benchmark: Steel Cantilever Beam (200 x 20 x 10 mm).

Built and solved 100% LIVE from scratch:
  1. Generates real 3D STEP (`beam.step`) in OpenCASCADE (`freecadcmd`).
  2. Generates 3 systematically refined quadratic C3D10 meshes (`coarse`, `medium`, `fine`) in `gmsh`.
  3. Solves all 3 static meshes + fine modal analysis LIVE in CalculiX (`/usr/bin/ccx`).
  4. Emits frozen Charter + case manifest (`cases/cantilever_beam_ok.json` and `cases/cantilever_beam_overloaded.json`)
     where mass parity is checked directly against `STEP volume * rho` and GCI runs directly on the 3 raw `.dat` files.

Analytical Euler-Bernoulli reference (L=200 mm, b=20 mm, h=10 mm, E=210 GPa, rho=7850 kg/m^3, F=500 N):
  - Volume = 40,000 mm^3 -> Mass = 314.0 g
  - I = b*h^3/12 = 1666.67 mm^4
  - Tip deflection delta = F*L^3 / (3*E*I) = 3.8095 mm = 3810 um
  - 1st bending frequency f1 = (1.875^2 / (2*pi*L^2)) * sqrt(E*I / (rho*A)) = 209.8 Hz
"""
from __future__ import annotations

import json
import math
import shutil
import subprocess
import tempfile
from pathlib import Path

BEAM_DIR = Path(__file__).resolve().parent
ROOT = BEAM_DIR.parent.parent
RAW_DIR = BEAM_DIR / "raw_ccx"

L_MM, B_MM, H_MM = 200.0, 20.0, 10.0
E_MPA = 210000.0
NU = 0.30
RHO_TONNE_MM3 = 7.85e-9  # consistent mm-N-tonne-s unit system (1 tonne = 1e6 g)


def _build_beam_step(step_path: Path, h_mm: float = H_MM) -> None:
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    if not freecad:
        raise RuntimeError("`freecadcmd` not found")
    with tempfile.NamedTemporaryFile("w", suffix=".py", encoding="utf-8", delete=False) as tf:
        tf.write(
            f"import Part\n"
            f"box = Part.makeBox({L_MM}, {B_MM}, {h_mm})\n"
            f"box.exportStep({str(step_path)!r})\n"
        )
        sp = Path(tf.name)
    try:
        res = subprocess.run([freecad, str(sp)], capture_output=True, text=True, check=False)
        if res.returncode != 0 or not step_path.is_file():
            raise RuntimeError(f"STEP export failed:\n{res.stdout}\n{res.stderr}")
    finally:
        sp.unlink(missing_ok=True)


def _mesh_step_to_inp(step_path: Path, lc_mm: float, out_msh_inp: Path) -> tuple[dict[int, tuple[float, float, float]], list[tuple[int, list[int]]]]:
    """Mesh STEP into quadratic C3D10 tetrahedra using system `gmsh` and parse nodes/elements."""
    gmsh_bin = shutil.which("gmsh")
    if not gmsh_bin:
        raise RuntimeError("`gmsh` not found")
    geo_path = out_msh_inp.with_suffix(".geo")
    geo_path.write_text(
        f'Merge "{step_path}";\n'
        f"Mesh.CharacteristicLengthMin = {lc_mm * 0.85:.4f};\n"
        f"Mesh.CharacteristicLengthMax = {lc_mm:.4f};\n"
        f"Mesh.ElementOrder = 2;\n"
        f"Mesh.SecondOrderIncomplete = 0;\n"
        f"Mesh.SaveAll = 1;\n"
        f"Mesh 3;\n"
        f'Save "{out_msh_inp}";\n',
        encoding="utf-8",
    )
    res = subprocess.run([gmsh_bin, "-3", str(geo_path), "-format", "inp", "-o", str(out_msh_inp)], capture_output=True, text=True, check=False)
    if res.returncode != 0 or not out_msh_inp.is_file():
        raise RuntimeError(f"gmsh failed:\n{res.stdout}\n{res.stderr}")
    geo_path.unlink(missing_ok=True)

    nodes: dict[int, tuple[float, float, float]] = {}
    elems: list[tuple[int, list[int]]] = []
    section = None
    with out_msh_inp.open("r", encoding="utf-8") as fh:
        for line in fh:
            s = line.strip()
            if not s or s.startswith("**"):
                continue
            if s.startswith("*"):
                up = s.upper()
                if up.startswith("*NODE"):
                    section = "node"
                elif up.startswith("*ELEMENT") and "C3D10" in up:
                    section = "c3d10"
                else:
                    section = None
                continue
            if section == "node":
                parts = [p.strip() for p in s.split(",")]
                nodes[int(parts[0])] = (float(parts[1]), float(parts[2]), float(parts[3]))
            elif section == "c3d10":
                parts = [int(p.strip()) for p in s.split(",") if p.strip()]
                elems.append((parts[0], parts[1:]))
    return nodes, elems


def _run_ccx_case(
    stem: str,
    nodes: dict[int, tuple[float, float, float]],
    elems: list[tuple[int, list[int]]],
    *,
    tip_load_n: float = 500.0,
    run_modal: bool = False,
) -> Path:
    ccx_bin = shutil.which("ccx")
    if not ccx_bin:
        raise RuntimeError("`ccx` not found")
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    root_nodes = sorted(nid for nid, (x, y, z) in nodes.items() if abs(x) < 1e-3)
    tip_nodes = sorted(nid for nid, (x, y, z) in nodes.items() if abs(x - L_MM) < 1e-3)
    if not root_nodes or not tip_nodes:
        raise RuntimeError(f"Failed to locate root ({len(root_nodes)}) or tip ({len(tip_nodes)}) nodes.")

    # Pick element set away from sharp clamped corner (x in [20, 180]) for honest engineering stress,
    # or mid-span / nominal bending gauge region (x in [40, 160]) -> analytical sigma(x=40) = 240 MPa.
    mid_elems = []
    for eid, conn in elems:
        xs = [nodes[nid][0] for nid in conn]
        xc = sum(xs) / len(xs)
        if 40.0 <= xc <= 160.0:
            mid_elems.append(eid)

    inp_path = RAW_DIR / f"{stem}.inp"
    lines = ["*HEADING", f"Cantilever beam {stem}", "*NODE, NSET=NALL"]
    for nid, (x, y, z) in sorted(nodes.items()):
        lines.append(f"{nid}, {x:.6f}, {y:.6f}, {z:.6f}")

    lines.append("*ELEMENT, TYPE=C3D10, ELSET=EALL")
    for eid, conn in elems:
        lines.append(f"{eid}, " + ", ".join(str(n) for n in conn))

    def _emit_set(kind: str, name: str, ids: list[int]) -> None:
        lines.append(f"*{kind}, {kind}={name}")
        for i in range(0, len(ids), 10):
            lines.append(", ".join(str(x) for x in ids[i : i + 10]))

    _emit_set("NSET", "N_ROOT", root_nodes)
    _emit_set("NSET", "N_TIP", tip_nodes)
    _emit_set("ELSET", "E_GAUGE", mid_elems)

    lines.extend([
        "*MATERIAL, NAME=STEEL_S355",
        "*ELASTIC",
        f"{E_MPA:.1f}, {NU:.3f}",
        "*DENSITY",
        f"{RHO_TONNE_MM3:.6e}",
        "*SOLID SECTION, ELSET=EALL, MATERIAL=STEEL_S355",
        "*BOUNDARY",
        "N_ROOT, 1, 3, 0.0",
    ])

    if run_modal:
        lines.extend([
            "*STEP",
            "*FREQUENCY",
            "4",
            "*END STEP",
        ])
    else:
        fz_per_node = -tip_load_n / len(tip_nodes)
        lines.extend([
            "*STEP",
            "*STATIC",
            "*CLOAD",
        ])
        for nid in tip_nodes:
            lines.append(f"{nid}, 3, {fz_per_node:.8f}")
        lines.extend([
            "*NODE PRINT, NSET=N_ROOT, TOTALS=ONLY",
            "RF",
            "*NODE PRINT, NSET=N_TIP",
            "U",
            "*EL PRINT, ELSET=E_GAUGE",
            "S",
            "*END STEP",
        ])

    inp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = subprocess.run([ccx_bin, "-i", stem], cwd=RAW_DIR, capture_output=True, text=True, check=False)
    (RAW_DIR / f"{stem}.log").write_text(res.stdout + "\n" + res.stderr, encoding="utf-8")
    if res.returncode != 0 or "Job finished" not in res.stdout:
        raise RuntimeError(f"CalculiX failed on {stem}:\n{res.stdout[-800:]}\n{res.stderr[-800:]}")
    return RAW_DIR / f"{stem}.dat"


def main() -> int:
    BEAM_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    step_ok = BEAM_DIR / "beam_200x20x10.step"
    step_thin = BEAM_DIR / "beam_200x20x8_wrong.step"
    _build_beam_step(step_ok, h_mm=10.0)
    _build_beam_step(step_thin, h_mm=8.0)

    meshes = {}
    for label, lc in [("coarse", 9.0), ("medium", 5.5), ("fine", 3.4)]:
        tmp_inp = RAW_DIR / f"_mesh_{label}.inp"
        nodes, elems = _mesh_step_to_inp(step_ok, lc, tmp_inp)
        tmp_inp.unlink(missing_ok=True)
        meshes[label] = (nodes, elems, lc)
        _run_ccx_case(f"beam_static_{label}", nodes, elems, tip_load_n=500.0, run_modal=False)
        print(f"Solved static {label} (lc={lc} mm): nodes={len(nodes)}, c3d10={len(elems)}")

    # Fine modal run (prints total mass in tonne -> scale 1e6 -> grams!)
    fnodes, felems, _ = meshes["fine"]
    _run_ccx_case("beam_modal_fine", fnodes, felems, run_modal=True)
    print("Solved modal fine")

    # Overloaded static run (F = 700 N -> deflection ~5.33 mm > 4.0 mm limit, stress > 355 MPa!)
    _run_ccx_case("beam_static_overloaded", fnodes, felems, tip_load_n=700.0, run_modal=False)
    print("Solved static overloaded (700 N)")

    charter = {
        "projectName": "Cantilever Beam S355 (200x20x10 mm, F=500 N)",
        "requiredModes": ["static_500N", "modal_free"],
        "allowedDetachedParts": [],
        "requirements": [
            {
                "reqId": "R1_reaction_balance",
                "type": "runParity",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "metric": "reaction_mag_mN",
                "target": 500000,
                "tolPermille": 5,
            },
            {
                "reqId": "R2_tip_deflection_limit",
                "type": "runUpperBound",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "metric": "max_disp_um",
                "maxVal": 4000,
            },
            {
                "reqId": "R3_gauge_mises_below_yield",
                "type": "runUpperBound",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "metric": "max_mises_kPa",
                "maxVal": 280000,
            },
            {
                "reqId": "R4_gci_tip_disp_converged",
                "type": "gciConverged",
                "mode": "static_500N",
                "studyId": "beam_tip_disp_gci",
                "maxGciPermille": 10,
                "allowMarginal": False,
            },
            {
                "reqId": "R5_step_mass_parity",
                "type": "stepMassParity",
                "mode": "modal_free",
                "runId": "beam_modal_fine",
                "densityKgM3": 7850,
                "tolPermille": 10,
            },
            {
                "reqId": "R6_first_natural_freq",
                "type": "runLowerBound",
                "mode": "modal_free",
                "runId": "beam_modal_fine",
                "metric": "mode_1_mHz",
                "minVal": 195000,
            },
            {
                "reqId": "R7_stress_elset_coverage",
                "type": "runLowerBound",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "metric": "stress_elset_coverage_permille",
                "minVal": 550,
            },
            {
                "reqId": "R8_rf_covers_all_boundaries",
                "type": "runLowerBound",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "metric": "rf_boundary_coverage_permille",
                "minVal": 1000,
            },
            {
                "reqId": "R9_step_length_min",
                "type": "cadLowerBound",
                "mode": "static_500N",
                "metric": "bbox_x_um",
                "minVal": 199500,
            },
            {
                "reqId": "R10_step_length_max",
                "type": "cadUpperBound",
                "mode": "static_500N",
                "metric": "bbox_x_um",
                "maxVal": 200500,
            },
        ],
    }

    case_ok = {
        "revision": "Rev A (500 N nominal, live gmsh+ccx)",
        "charter": charter,
        "geometry": {
            "stepPath": "../examples/cantilever_beam/beam_200x20x10.step",
            "volTolMm3": 0.001,
            "contactTolMm": 0.20,
        },
        "runs": [
            {
                "runId": "beam_static_fine",
                "mode": "static_500N",
                "path": "../examples/cantilever_beam/raw_ccx/beam_static_fine.dat",
            },
            {
                "runId": "beam_modal_fine",
                "mode": "modal_free",
                "path": "../examples/cantilever_beam/raw_ccx/beam_modal_fine.dat",
                "massUnitToG": 1000000.0,
            },
        ],
        "gciStudies": [
            {
                "studyId": "beam_tip_disp_gci",
                "mode": "static_500N",
                "finePath": "../examples/cantilever_beam/raw_ccx/beam_static_fine.dat",
                "medPath": "../examples/cantilever_beam/raw_ccx/beam_static_medium.dat",
                "coarsePath": "../examples/cantilever_beam/raw_ccx/beam_static_coarse.dat",
                "qoi": "max_disp",
                "formalOrder": 3.0,  # P2 (C3D10) L2 displacement formal order = k + 1 = 3.0
            }
        ],
        "artifacts": [],
    }

    case_bad = {
        "revision": "Rev B (wrong thin STEP + overloaded 700 N)",
        "charter": charter,
        "geometry": {
            "stepPath": "../examples/cantilever_beam/beam_200x20x8_wrong.step",
            "volTolMm3": 0.001,
            "contactTolMm": 0.20,
        },
        "runs": [
            {
                "runId": "beam_static_fine",
                "mode": "static_500N",
                "path": "../examples/cantilever_beam/raw_ccx/beam_static_overloaded.dat",
            },
            {
                "runId": "beam_modal_fine",
                "mode": "modal_free",
                "path": "../examples/cantilever_beam/raw_ccx/beam_modal_fine.dat",
                "massUnitToG": 1000000.0,
            },
        ],
        "gciStudies": [
            {
                "studyId": "beam_tip_disp_gci",
                "mode": "static_500N",
                "finePath": "../examples/cantilever_beam/raw_ccx/beam_static_fine.dat",
                "medPath": "../examples/cantilever_beam/raw_ccx/beam_static_medium.dat",
                "coarsePath": "../examples/cantilever_beam/raw_ccx/beam_static_coarse.dat",
                "qoi": "max_disp",
                "formalOrder": 3.0,  # P2 (C3D10) L2 displacement formal order = k + 1 = 3.0
            }
        ],
        "artifacts": [],
    }

    cases_dir = ROOT / "cases"
    cases_dir.mkdir(parents=True, exist_ok=True)
    (cases_dir / "cantilever_beam_ok.json").write_text(json.dumps(case_ok, indent=2) + "\n", encoding="utf-8")
    (cases_dir / "cantilever_beam_bad.json").write_text(json.dumps(case_bad, indent=2) + "\n", encoding="utf-8")
    print("Emitted cases/cantilever_beam_ok.json and cases/cantilever_beam_bad.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
