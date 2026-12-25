#!/usr/bin/env python3
"""Independent mechanical domain benchmark (v4): Steel Cantilever Beam (200 x 20 x 10 mm).

Built and solved 100% LIVE from scratch with cryptographic STEP -> INP mesh manifests:
  1. Generates real 3D STEP (`beam_200x20x10.step` and `beam_200x20x8_wrong.step`) in OpenCASCADE (`freecadcmd`).
  2. Generates 3 systematically refined quadratic C3D10 meshes (`coarse`, `medium`, `fine`) in `gmsh`.
  3. Writes cryptographic `*_mesh_manifest.json` (`step_sha256` -> `inp_sha256`) for every solved mesh.
  4. Solves all 3 static meshes + fine modal + overloaded 700 N case LIVE in CalculiX (`/usr/bin/ccx`).
  5. Emits physically separated v4 files:
     - `cases/cantilever_beam/charter.json`
     - `cases/cantilever_beam/manifest_ok.json`
     - `cases/cantilever_beam/manifest_bad.json`
"""
from __future__ import annotations

import hashlib
import json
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
RHO_TONNE_MM3 = 7.85e-9  # consistent MM_N_tonne_s unit system


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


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
    step_path: Path,
    lc_mm: float,
    nodes: dict[int, tuple[float, float, float]],
    elems: list[tuple[int, list[int]]],
    *,
    tip_load_n: float = 500.0,
    run_modal: bool = False,
) -> tuple[Path, Path]:
    ccx_bin = shutil.which("ccx")
    if not ccx_bin:
        raise RuntimeError("`ccx` not found")
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    root_nodes = sorted(nid for nid, (x, y, z) in nodes.items() if abs(x) < 1e-3)
    tip_nodes = sorted(nid for nid, (x, y, z) in nodes.items() if abs(x - L_MM) < 1e-3)
    if not root_nodes or not tip_nodes:
        raise RuntimeError(f"Failed to locate root ({len(root_nodes)}) or tip ({len(tip_nodes)}) nodes.")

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

    # Emit full run provenance manifest binding STEP -> INP -> DAT/STA/LOG (closes P0-2!)
    dat_path = RAW_DIR / f"{stem}.dat"
    sta_path = RAW_DIR / f"{stem}.sta"
    log_path = RAW_DIR / f"{stem}.log"
    mm_path = RAW_DIR / f"{stem}_mesh_manifest.json"
    mm_path.write_text(
        json.dumps(
            {
                "schema": "engcert.run_manifest.v4.1",
                "mesher": "gmsh",
                "solver": "CalculiX",
                "lc_mm": lc_mm,
                "nodes": len(nodes),
                "elements_c3d10": len(elems),
                "step_file": step_path.name,
                "step_sha256": _sha256(step_path),
                "inp_file": inp_path.name,
                "inp_sha256": _sha256(inp_path),
                "dat_file": dat_path.name,
                "dat_sha256": _sha256(dat_path),
                "sta_sha256": _sha256(sta_path) if sta_path.is_file() else "",
                "log_sha256": _sha256(log_path) if log_path.is_file() else "",
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return dat_path, mm_path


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
        _run_ccx_case(f"beam_static_{label}", step_ok, lc, nodes, elems, tip_load_n=500.0, run_modal=False)
        print(f"Solved static {label} (lc={lc} mm): nodes={len(nodes)}, c3d10={len(elems)}")

    fnodes, felems, flc = meshes["fine"]
    _run_ccx_case("beam_modal_fine", step_ok, flc, fnodes, felems, run_modal=True)
    print("Solved modal fine")

    _run_ccx_case("beam_static_overloaded", step_ok, flc, fnodes, felems, tip_load_n=700.0, run_modal=False)
    print("Solved static overloaded (700 N)")

    charter = {
        "projectName": "Cantilever Beam S355 (200x20x10 mm, F=500 N)",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.20},
        "requiredModes": [
            {"name": "static_500N", "kind": "physics"},
            {"name": "modal_free", "kind": "physics"},
        ],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "artifactPolicies": {},
        "runAuditPolicies": {},
        "requirements": [
            {
                "reqId": "R0_static_units",
                "type": "runUnitSystem",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "expectedUnits": "MM_N_tonne_s",
            },
            {
                "reqId": "R0b_modal_units",
                "type": "runUnitSystem",
                "mode": "modal_free",
                "runId": "beam_modal_fine",
                "expectedUnits": "MM_N_tonne_s",
            },
            {
                "reqId": "R1_reaction_balance",
                "type": "runParity",
                "mode": "static_500N",
                "runId": "beam_static_fine",
                "metric": "reaction_mag_mN",
                "target": 500000,
                "absTol": 0,
                "relTolPermille": 5,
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
                "targetRunId": "beam_static_fine",
                "qoiKey": "max_disp_um",
                "formalOrderMilli": 3000,
                "maxGciPermille": 10,
                "allowMarginal": False,
            },
            {
                "reqId": "R5_step_mass_parity",
                "type": "submodelMassParity",
                "mode": "modal_free",
                "runId": "beam_modal_fine",
                "parts": [{"partName": "*", "densityKgM3": 7850}],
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
                "metric": "bbox_x_um",
                "minVal": 199500,
            },
            {
                "reqId": "R10_step_length_max",
                "type": "cadUpperBound",
                "metric": "bbox_x_um",
                "maxVal": 200500,
            },
        ],
    }

    manifest_ok = {
        "revision": "Rev A (500 N nominal, live gmsh+ccx)",
        "geometry": {
            "stepPath": "../../examples/cantilever_beam/beam_200x20x10.step",
        },
        "runs": [
            {
                "runId": "beam_static_fine",
                "mode": "static_500N",
                "unitSystem": "MM_N_tonne_s",
                "path": "../../examples/cantilever_beam/raw_ccx/beam_static_fine.dat",
                "meshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_fine_mesh_manifest.json",
            },
            {
                "runId": "beam_modal_fine",
                "mode": "modal_free",
                "unitSystem": "MM_N_tonne_s",
                "path": "../../examples/cantilever_beam/raw_ccx/beam_modal_fine.dat",
                "meshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_modal_fine_mesh_manifest.json",
            },
        ],
        "gciStudies": [
            {
                "studyId": "beam_tip_disp_gci",
                "mode": "static_500N",
                "unitSystem": "MM_N_tonne_s",
                "qoiKey": "max_disp_um",
                "formalOrder": 3.0,
                "finePath": "../../examples/cantilever_beam/raw_ccx/beam_static_fine.dat",
                "medPath": "../../examples/cantilever_beam/raw_ccx/beam_static_medium.dat",
                "coarsePath": "../../examples/cantilever_beam/raw_ccx/beam_static_coarse.dat",
                "meshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_fine_mesh_manifest.json",
                "medMeshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_medium_mesh_manifest.json",
                "coarseMeshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_coarse_mesh_manifest.json",
            }
        ],
        "rkdPackages": [],
        "artifacts": [],
    }

    manifest_bad = {
        "revision": "Rev B (overloaded 700 N + stale GCI fine run)",
        "geometry": {
            "stepPath": "../../examples/cantilever_beam/beam_200x20x10.step",
        },
        "runs": [
            {
                "runId": "beam_static_fine",
                "mode": "static_500N",
                "unitSystem": "MM_N_tonne_s",
                "path": "../../examples/cantilever_beam/raw_ccx/beam_static_overloaded.dat",
                "meshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_overloaded_mesh_manifest.json",
            },
            {
                "runId": "beam_modal_fine",
                "mode": "modal_free",
                "unitSystem": "MM_N_tonne_s",
                "path": "../../examples/cantilever_beam/raw_ccx/beam_modal_fine.dat",
                "meshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_modal_fine_mesh_manifest.json",
            },
        ],
        "gciStudies": [
            {
                "studyId": "beam_tip_disp_gci",
                "mode": "static_500N",
                "unitSystem": "MM_N_tonne_s",
                "qoiKey": "max_disp_um",
                "formalOrder": 3.0,
                "finePath": "../../examples/cantilever_beam/raw_ccx/beam_static_fine.dat",
                "medPath": "../../examples/cantilever_beam/raw_ccx/beam_static_medium.dat",
                "coarsePath": "../../examples/cantilever_beam/raw_ccx/beam_static_coarse.dat",
                "meshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_fine_mesh_manifest.json",
                "medMeshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_medium_mesh_manifest.json",
                "coarseMeshManifestPath": "../../examples/cantilever_beam/raw_ccx/beam_static_coarse_mesh_manifest.json",
            }
        ],
        "rkdPackages": [],
        "artifacts": [],
    }

    cdir = ROOT / "cases" / "cantilever_beam"
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "charter.json").write_text(json.dumps(charter, indent=2) + "\n", encoding="utf-8")
    (cdir / "manifest_ok.json").write_text(json.dumps(manifest_ok, indent=2) + "\n", encoding="utf-8")
    (cdir / "manifest_bad.json").write_text(json.dumps(manifest_bad, indent=2) + "\n", encoding="utf-8")
    print("Emitted cases/cantilever_beam/{charter.json, manifest_ok.json, manifest_bad.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
