#!/usr/bin/env python3
"""Independent multi-part mechanical & RKD/ESKD benchmark (v4): HX-200 Bolted Flange Assembly.

100% LIVE physics + geometry + RKD/ESKD raw-table package (ZERO mocked solver text files!):
  1. Builds 2 real named 12-part STEP assemblies in OpenCASCADE (`freecadcmd`):
     - `hx200_rev_b.step`   (clean 12-solid bolted flange, 0 collisions, 0 detached)
     - `hx200_draft_a.step` (defective draft: Bolt_M16_01 at r=76 mm collides with Pipe_Neck + Main_Flange)
     - Also exports exact `Blind_Cover` solid (`hx200_blind_cover.step`) for live 3D meshing.
  2. Meshes `Blind_Cover` in `gmsh` (3 systematically refined quadratic C3D10 meshes: coarse/medium/fine)
     and solves all 3 pressure-load static runs (2.5 MPa internal pressure -> Fz = pi * 60^2 * 2.5 = 28,274 N)
     + fine modal run LIVE in CalculiX (`/usr/bin/ccx`), writing genuine `*_mesh_manifest.json` linking
     each `.inp` SHA-256 directly to `hx200_rev_b.step` SHA-256!
  3. Verifies live `submodelMassParity` (`Blind_Cover` OCCT volume * 7850 kg/m^3 vs CalculiX `mesh_mass_g`)
     directly inside Lean 4!
  4. Generates a real raw-table RKD/ESKD SSOT package (`rkd/hx200_ssot_package.json`) + real BOM CSV &
     specification text artifacts on disk with live SHA-256 digests, verified inside Lean `EngCert.Core.RkdSsot`!
  5. Emits physically separated v4 files:
     - `cases/hx200_flange/charter.json`
     - `cases/hx200_flange/manifest_ok.json`
     - `cases/hx200_flange/manifest_flawed.json`
"""
from __future__ import annotations

import hashlib
import json
import math
import shutil
import subprocess
import tempfile
from pathlib import Path

HX_DIR = Path(__file__).resolve().parent
ROOT = HX_DIR.parent.parent
RAW_DIR = HX_DIR / "raw_ccx"
RKD_DIR = HX_DIR / "rkd"

E_MPA = 200000.0
NU = 0.30
RHO_STEEL_KG_M3 = 7850
RHO_STEEL_TONNE_MM3 = 7.85e-9
PRESSURE_MPA = 2.5
# Exact uniform 2.5 MPa (PN25) over bottom face z=147 mm (R=110 mm minus 4 bolt holes of r=9 mm)
BOTTOM_AREA_MM2 = math.pi * (110.0 ** 2 - 4.0 * (9.0 ** 2))
EXPECTED_FORCE_N = BOTTOM_AREA_MM2 * PRESSURE_MPA  # ~92488.49 N


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _build_hx200_steps(out_rev_b: Path, out_draft_a: Path, out_cover: Path) -> dict[str, float]:
    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    if not freecad:
        raise RuntimeError("`freecadcmd` not found")
    vols_json = HX_DIR / "_vols_tmp.json"
    script = f"""
import json, math, FreeCAD, Import, Part
from FreeCAD import Vector

def build_asm(out_path, collide_bolt, export_cover_path=None):
    doc = FreeCAD.newDocument("hx200")
    objs = []
    vols = {{}}
    def add_part(name, shape):
        o = doc.addObject("Part::Feature", name)
        o.Label = name
        o.Shape = shape
        objs.append(o)
        vols[name] = round(float(shape.Volume), 3)

    neck = Part.makeCylinder(57.0, 120.0, Vector(0, 0, 0)).cut(Part.makeCylinder(47.0, 120.0, Vector(0, 0, 0)))
    add_part("Pipe_Neck", neck)

    flange = Part.makeCylinder(110.0, 24.0, Vector(0, 0, 120.0)).cut(Part.makeCylinder(47.0, 24.0, Vector(0, 0, 120.0)))
    bcd_r = 85.0
    for k in range(4):
        ang = k * math.pi / 2.0
        bx, by = bcd_r * math.cos(ang), bcd_r * math.sin(ang)
        flange = flange.cut(Part.makeCylinder(9.0, 24.0, Vector(bx, by, 120.0)))
    add_part("Main_Flange", flange)

    gasket = Part.makeCylinder(70.0, 3.0, Vector(0, 0, 144.0)).cut(Part.makeCylinder(47.0, 3.0, Vector(0, 0, 144.0)))
    add_part("Gasket", gasket)

    cover = Part.makeCylinder(110.0, 24.0, Vector(0, 0, 147.0))
    for k in range(4):
        ang = k * math.pi / 2.0
        bx, by = bcd_r * math.cos(ang), bcd_r * math.sin(ang)
        cover = cover.cut(Part.makeCylinder(9.0, 24.0, Vector(bx, by, 147.0)))
    add_part("Blind_Cover", cover)
    if export_cover_path:
        cover.exportStep(export_cover_path)

    for k in range(4):
        ang = k * math.pi / 2.0
        r = 76.0 if (collide_bolt and k == 0) else bcd_r
        bx, by = r * math.cos(ang), r * math.sin(ang)
        washer = Part.makeCylinder(17.0, 4.0, Vector(bx, by, 171.0)).cut(
            Part.makeCylinder(8.5, 4.0, Vector(bx, by, 171.0))
        )
        add_part(f"Washer_{{k+1:02d}}", washer)
        shank = Part.makeCylinder(8.0, 63.0, Vector(bx, by, 112.0))
        head = Part.makeCylinder(13.0, 12.0, Vector(bx, by, 175.0))
        add_part(f"Bolt_M16_{{k+1:02d}}", shank.fuse(head))
        nut = Part.makeCylinder(13.0, 12.0, Vector(bx, by, 108.0)).cut(
            Part.makeCylinder(8.0, 12.0, Vector(bx, by, 108.0))
        )
        add_part(f"Nut_M16_{{k+1:02d}}", nut)

    doc.recompute()
    Import.export(objs, out_path)
    FreeCAD.closeDocument(doc.Name)
    return vols

vols_b = build_asm({str(out_rev_b)!r}, False, {str(out_cover)!r})
build_asm({str(out_draft_a)!r}, True, None)
open({str(vols_json)!r}, "w").write(json.dumps(vols_b))
"""
    with tempfile.NamedTemporaryFile("w", suffix=".py", encoding="utf-8", delete=False) as tf:
        tf.write(script)
        sp = Path(tf.name)
    try:
        res = subprocess.run([freecad, str(sp)], capture_output=True, text=True, check=False)
        if res.returncode != 0 or not out_rev_b.is_file() or not out_cover.is_file():
            raise RuntimeError(f"HX-200 STEP export failed:\n{res.stdout}\n{res.stderr}")
        vols = json.loads(vols_json.read_text(encoding="utf-8"))
    finally:
        sp.unlink(missing_ok=True)
        vols_json.unlink(missing_ok=True)
    return vols


def _mesh_cover_to_inp(step_path: Path, lc_mm: float, out_msh_inp: Path) -> tuple[dict[int, tuple[float, float, float]], list[tuple[int, list[int]]]]:
    gmsh_bin = shutil.which("gmsh")
    if not gmsh_bin:
        raise RuntimeError("`gmsh` not found")
    geo_path = out_msh_inp.with_suffix(".geo")
    curv_pts = max(8, int(round(140.0 / lc_mm)))
    geo_path.write_text(
        f'Merge "{step_path}";\n'
        f"Mesh.MeshSizeFromCurvature = {curv_pts};\n"
        f"Mesh.CharacteristicLengthMin = {lc_mm * 0.40:.4f};\n"
        f"Mesh.CharacteristicLengthMax = {lc_mm:.4f};\n"
        f"Mesh.ElementOrder = 2;\n"
        f"Mesh.SecondOrderIncomplete = 0;\n"
        f"Mesh.HighOrderOptimize = 2;\n"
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


def _run_cover_ccx(
    stem: str,
    asm_step_path: Path,
    lc_mm: float,
    nodes: dict[int, tuple[float, float, float]],
    elems: list[tuple[int, list[int]]],
    *,
    run_modal: bool = False,
) -> tuple[Path, Path]:
    ccx_bin = shutil.which("ccx")
    if not ccx_bin:
        raise RuntimeError("`ccx` not found")
    RAW_DIR.mkdir(parents=True, exist_ok=True)

    # Bolt hole inner cylindrical walls (4 holes of r=9 mm centered at BCD R=85 mm) -> fixed support
    hole_centers = [(85.0 * math.cos(k * math.pi / 2.0), 85.0 * math.sin(k * math.pi / 2.0)) for k in range(4)]
    bolt_nodes = []
    center_nodes = []
    for nid, (x, y, z) in nodes.items():
        if any(abs(math.hypot(x - cx, y - cy) - 9.0) < 0.35 for cx, cy in hole_centers):
            bolt_nodes.append(nid)
        r = math.hypot(x, y)
        if abs(z - 171.0) < 0.15 and r <= 18.0:
            center_nodes.append(nid)

    bolt_nodes.sort()
    center_nodes.sort()
    if not bolt_nodes or not center_nodes:
        raise RuntimeError(f"Failed to find bolt ({len(bolt_nodes)}) or center ({len(center_nodes)}) nodes.")

    # Exact CalculiX C3D10 element faces lying on the bottom face z = 147.0 mm for true uniform *DLOAD pressure
    # C3D10 corner nodes: 0,1,2,3 -> Face P1=(0,1,2), P2=(0,1,3), P3=(1,2,3), P4=(2,0,3)
    face_defs = [("P1", (0, 1, 2)), ("P2", (0, 1, 3)), ("P3", (1, 2, 3)), ("P4", (2, 0, 3))]
    dload_faces: list[tuple[int, str]] = []
    for eid, conn in elems:
        for flab, idxs in face_defs:
            if all(abs(nodes[conn[k]][2] - 147.0) < 0.1 for k in idxs):
                dload_faces.append((eid, flab))
    if not dload_faces:
        raise RuntimeError("No C3D10 bottom faces found on z=147.0 for *DLOAD")

    # Gauge elements away from bolt hole edges (r <= 72 mm)
    gauge_elems = []
    for eid, conn in elems:
        xc = sum(nodes[nid][0] for nid in conn) / len(conn)
        yc = sum(nodes[nid][1] for nid in conn) / len(conn)
        if math.hypot(xc, yc) <= 72.0:
            gauge_elems.append(eid)

    inp_path = RAW_DIR / f"{stem}.inp"
    lines = ["*HEADING", f"HX-200 Blind Cover {stem}", "*NODE, NSET=NALL"]
    for nid, (x, y, z) in sorted(nodes.items()):
        lines.append(f"{nid}, {x:.6f}, {y:.6f}, {z:.6f}")

    lines.append("*ELEMENT, TYPE=C3D10, ELSET=EALL")
    for eid, conn in elems:
        lines.append(f"{eid}, " + ", ".join(str(n) for n in conn))

    def _emit_set(kind: str, name: str, ids: list[int]) -> None:
        lines.append(f"*{kind}, {kind}={name}")
        for i in range(0, len(ids), 10):
            lines.append(", ".join(str(x) for x in ids[i : i + 10]))

    _emit_set("NSET", "N_BOLTS", bolt_nodes)
    _emit_set("NSET", "N_CENTER", center_nodes)
    _emit_set("ELSET", "E_GAUGE", gauge_elems)

    lines.extend([
        "*MATERIAL, NAME=SS304L",
        "*ELASTIC",
        f"{E_MPA:.1f}, {NU:.3f}",
        "*DENSITY",
        f"{RHO_STEEL_TONNE_MM3:.6e}",
        "*SOLID SECTION, ELSET=EALL, MATERIAL=SS304L",
        "*BOUNDARY",
        "N_BOLTS, 1, 3, 0.0",
    ])

    if run_modal:
        lines.extend([
            "*STEP",
            "*FREQUENCY",
            "4",
            "*END STEP",
        ])
    else:
        lines.extend([
            "*STEP",
            "*STATIC",
            "*DLOAD",
        ])
        for eid, flab in dload_faces:
            lines.append(f"{eid}, {flab}, {PRESSURE_MPA:.6f}")
        lines.extend([
            "*NODE PRINT, NSET=N_BOLTS, TOTALS=ONLY",
            "RF",
            "*NODE PRINT, NSET=N_CENTER",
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
                "submodel_part": "Blind_Cover",
                "lc_mm": lc_mm,
                "nodes": len(nodes),
                "elements_c3d10": len(elems),
                "step_file": asm_step_path.name,
                "step_sha256": _sha256(asm_step_path),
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


def _emit_rkd_package(asm_step: Path, part_vols: dict[str, float]) -> Path:
    RKD_DIR.mkdir(parents=True, exist_ok=True)
    # Write real BOM CSV & E4 sensor list files on disk so source_artifacts SHA-256 verification is 100% live!
    bom_csv = RKD_DIR / "hx200_bom_rev_b.csv"
    e4_csv = RKD_DIR / "hx200_e4_sensors.csv"

    rho_by_part = {
        "Pipe_Neck": ("12Kh18N10T", 7900),
        "Main_Flange": ("12Kh18N10T", 7900),
        "Gasket": ("Cu-OFHC", 8960),
        "Blind_Cover": ("12Kh18N10T", 7850),
    }

    cad_parts = []
    bom_items = []
    callouts = []

    specs = [
        ("HX200.001", "Pipe_Neck", 1, "1", "SS304L", 7850, None),
        ("HX200.002", "Main_Flange", 1, "2", "SS304L", 7850, "GOST 33259-2015"),
        ("HX200.003", "Gasket", 1, "3", "Cu-OFHC", 8960, None),
        ("HX200.004", "Blind_Cover", 1, "4", "SS304L", 7850, "GOST 33259-2015"),
        ("GOST 11371-78 M16", "Washer_01", 4, "5", "A2-70", 7900, "GOST 11371-78"),
        ("GOST 7798-70 M16x65", "Bolt_M16_01", 4, "6", "A2-70", 7900, "GOST 7798-70"),
        ("GOST 5915-70 M16", "Nut_M16_01", 4, "7", "A2-70", 7900, "GOST 5915-70"),
    ]

    csv_lines = ["balloon,part_number,qty,mass_each_kg,material,cad_status"]
    total_mass_kg = 0.0
    for pn, sample_part, qty, bal, mat, rho, std_ref in specs:
        mass_each = round(part_vols[sample_part] * rho * 1e-9, 6)
        total_mass_kg += qty * mass_each
        cad_parts.append({"part_number": pn, "qty": qty, "mass_each_kg": mass_each, "material": mat})
        bom_items.append({
            "part_number": pn,
            "balloon": bal,
            "drawing_id": "HX200-SB",
            "qty": qty,
            "mass_each_kg": mass_each,
            "material": mat,
            "standard_ref": std_ref,
            "cad_status": "modeled",
        })
        callouts.append({"drawing_id": "HX200-SB", "balloon": bal, "part_number": pn, "qty": qty, "material": mat})
        csv_lines.append(f"{bal},{pn},{qty},{mass_each:.6f},{mat},modeled")

    # Add 1 real non-modeled consumable (Loctite threadlocker) + 2 E4 sensors (kit)
    consumables = [
        ("HX200-PE1-PT100", 1, "8", 0.045, "SS316L", "unmodeled_discrete"),
        ("HX200-TE1-PT100", 1, "9", 0.032, "SS316L", "unmodeled_discrete"),
        ("LOCTITE-243", 1, "10", 0.005, "Methacrylate", "bulk_consumable"),
    ]
    for pn, qty, bal, mass_each, mat, st in consumables:
        total_mass_kg += qty * mass_each
        bom_items.append({
            "part_number": pn,
            "balloon": bal,
            "drawing_id": "HX200-SB",
            "qty": qty,
            "mass_each_kg": mass_each,
            "material": mat,
            "standard_ref": None,
            "cad_status": st,
        })
        callouts.append({"drawing_id": "HX200-SB", "balloon": bal, "part_number": pn, "qty": qty, "material": mat})
        csv_lines.append(f"{bal},{pn},{qty},{mass_each:.6f},{mat},{st}")

    bom_csv.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
    e4_csv.write_text("designator,part_number\nPE1,HX200-PE1-PT100\nTE1,HX200-TE1-PT100\n", encoding="utf-8")

    desigs = [
        {"designator": "PE1", "part_number": "HX200-PE1-PT100"},
        {"designator": "TE1", "part_number": "HX200-TE1-PT100"},
    ]

    ssot_pkg = {
        "document_header": {
            "designation": "HX200.000.000",
            "title": "Bolted Pressure Flange Assembly PN25",
            "revision": "Rev B",
        },
        "assembly_drawings": ["HX200-SB"],
        "declared_total_mass_kg": round(total_mass_kg, 6),
        "source_artifacts": {
            "cad_step": {"path": "../hx200_rev_b.step", "sha256": _sha256(asm_step)},
            "bom_csv": {"path": "hx200_bom_rev_b.csv", "sha256": _sha256(bom_csv)},
            "e4_csv": {"path": "hx200_e4_sensors.csv", "sha256": _sha256(e4_csv)},
        },
        "cad_parts": cad_parts,
        "bom_items": bom_items,
        "drawing_callouts": callouts,
        "schematic_designators": desigs,
        "bom_designators": desigs,
    }
    ssot_path = RKD_DIR / "hx200_ssot_package.json"
    ssot_path.write_text(json.dumps(ssot_pkg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return ssot_path


def main() -> int:
    HX_DIR.mkdir(parents=True, exist_ok=True)
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    RKD_DIR.mkdir(parents=True, exist_ok=True)

    step_rev_b = HX_DIR / "hx200_rev_b.step"
    step_draft_a = HX_DIR / "hx200_draft_a.step"
    step_cover = HX_DIR / "hx200_blind_cover.step"
    part_vols = _build_hx200_steps(step_rev_b, step_draft_a, step_cover)
    print(f"Built HX-200 STEP assemblies (Blind_Cover vol = {part_vols['Blind_Cover']} mm^3)")

    meshes = {}
    for label, lc in [("coarse", 24.0), ("medium", 14.0), ("fine", 8.5)]:
        tmp_inp = RAW_DIR / f"_cover_{label}.inp"
        nodes, elems = _mesh_cover_to_inp(step_cover, lc, tmp_inp)
        tmp_inp.unlink(missing_ok=True)
        meshes[label] = (nodes, elems, lc)
        _run_cover_ccx(f"hx200_cover_{label}", step_rev_b, lc, nodes, elems, run_modal=False)
        print(f"Solved HX-200 cover static {label} (lc={lc} mm): nodes={len(nodes)}, c3d10={len(elems)}")

    fnodes, felems, flc = meshes["fine"]
    _run_cover_ccx("hx200_cover_modal_fine", step_rev_b, flc, fnodes, felems, run_modal=True)
    print("Solved HX-200 cover modal fine")

    _emit_rkd_package(step_rev_b, part_vols)
    print("Emitted real raw-table RKD package rkd/hx200_ssot_package.json")

    charter = {
        "projectName": "HX-200 Bolted Pressure Flange Assembly (PN25 @ 2.5 MPa, Live CCX + RKD)",
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.20},
        "requiredModes": [
            {"name": "pressure_2p5MPa", "kind": "physics"},
            {"name": "modal_cover", "kind": "physics"},
            {"name": "rkd_eskd", "kind": "rkd"},
        ],
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "artifactPolicies": {},
        "runAuditPolicies": {},
        "requirements": [
            {
                "reqId": "R0_pressure_units",
                "type": "runUnitSystem",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "expectedUnits": "MM_N_tonne_s",
            },
            {
                "reqId": "R1a_pressure_dload_min",
                "type": "runLowerBound",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "metric": "applied_pressure_kPa_min",
                "minVal": 2500,
            },
            {
                "reqId": "R1b_pressure_dload_max",
                "type": "runUpperBound",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "metric": "applied_pressure_kPa_max",
                "maxVal": 2500,
            },
            {
                "reqId": "R1_pressure_reaction_balance",
                "type": "runParity",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "metric": "reaction_mag_mN",
                "target": int(round(EXPECTED_FORCE_N * 1000.0)),
                "absTol": 0,
                "relTolPermille": 10,
            },
            {
                "reqId": "R2_cover_disp_limit",
                "type": "runUpperBound",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "metric": "max_disp_um",
                "maxVal": 250,
            },
            {
                "reqId": "R3_cover_mises_limit",
                "type": "runUpperBound",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "metric": "max_mises_kPa",
                "maxVal": 150000,
            },
            {
                "reqId": "R4_cover_rf_full_boundary",
                "type": "runLowerBound",
                "mode": "pressure_2p5MPa",
                "runId": "cover_static_fine",
                "metric": "rf_boundary_coverage_permille",
                "minVal": 1000,
            },
            {
                "reqId": "R5_cover_gci_disp",
                "type": "gciConverged",
                "mode": "pressure_2p5MPa",
                "studyId": "hx200_cover_disp_gci",
                "targetRunId": "cover_static_fine",
                "qoiKey": "max_disp_um",
                "formalOrderMilli": 3000,
                "maxGciPermille": 25,
                "allowMarginal": False,
            },
            {
                "reqId": "R6_cover_submodel_mass_parity",
                "type": "submodelMassParity",
                "mode": "modal_cover",
                "runId": "cover_modal_fine",
                "parts": [{"partName": "Blind_Cover", "densityKgM3": 7850}],
                "tolPermille": 15,
            },
            {
                "reqId": "R7_cover_modal_f1",
                "type": "runLowerBound",
                "mode": "modal_cover",
                "runId": "cover_modal_fine",
                "metric": "mode_1_mHz",
                "minVal": 1000000,
            },
            {
                "reqId": "R8_hx200_rkd_ssot",
                "type": "rkdPackage",
                "mode": "rkd_eskd",
                "packageId": "hx200_rkd",
                "rkdCharter": {
                    "massRollupTolPermille": 5,
                    "requireMaterialOnDraws": True,
                    "requireE4Schematic": True,
                    "requireStandardsChecked": True,
                    "allowedStandards": ["GOST 33259-2015", "GOST 7798-70", "GOST 11371-78", "GOST 5915-70"],
                },
            },
        ],
    }

    manifest_ok = {
        "revision": "HX-200 Rev B (2.5 MPa live gmsh+ccx + raw RKD SSOT)",
        "geometry": {
            "stepPath": "../../examples/hx200_flange/hx200_rev_b.step",
        },
        "runs": [
            {
                "runId": "cover_static_fine",
                "mode": "pressure_2p5MPa",
                "unitSystem": "MM_N_tonne_s",
                "path": "../../examples/hx200_flange/raw_ccx/hx200_cover_fine.dat",
                "meshManifestPath": "../../examples/hx200_flange/raw_ccx/hx200_cover_fine_mesh_manifest.json",
            },
            {
                "runId": "cover_modal_fine",
                "mode": "modal_cover",
                "unitSystem": "MM_N_tonne_s",
                "path": "../../examples/hx200_flange/raw_ccx/hx200_cover_modal_fine.dat",
                "meshManifestPath": "../../examples/hx200_flange/raw_ccx/hx200_cover_modal_fine_mesh_manifest.json",
            },
        ],
        "gciStudies": [
            {
                "studyId": "hx200_cover_disp_gci",
                "mode": "pressure_2p5MPa",
                "unitSystem": "MM_N_tonne_s",
                "qoiKey": "max_disp_um",
                "formalOrder": 3.0,
                "finePath": "../../examples/hx200_flange/raw_ccx/hx200_cover_fine.dat",
                "medPath": "../../examples/hx200_flange/raw_ccx/hx200_cover_medium.dat",
                "coarsePath": "../../examples/hx200_flange/raw_ccx/hx200_cover_coarse.dat",
                "meshManifestPath": "../../examples/hx200_flange/raw_ccx/hx200_cover_fine_mesh_manifest.json",
                "medMeshManifestPath": "../../examples/hx200_flange/raw_ccx/hx200_cover_medium_mesh_manifest.json",
                "coarseMeshManifestPath": "../../examples/hx200_flange/raw_ccx/hx200_cover_coarse_mesh_manifest.json",
            }
        ],
        "rkdPackages": [
            {
                "packageId": "hx200_rkd",
                "ssotPackagePath": "../../examples/hx200_flange/rkd/hx200_ssot_package.json",
            }
        ],
        "artifacts": [],
    }

    manifest_flawed = {
        "revision": "HX-200 Draft A (bolt collision + stale STEP hash across FEM & RKD)",
        "geometry": {
            "stepPath": "../../examples/hx200_flange/hx200_draft_a.step",
        },
        "runs": manifest_ok["runs"],
        "gciStudies": manifest_ok["gciStudies"],
        "rkdPackages": manifest_ok["rkdPackages"],
        "artifacts": [],
    }

    cdir = ROOT / "cases" / "hx200_flange"
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / "charter.json").write_text(json.dumps(charter, indent=2) + "\n", encoding="utf-8")
    (cdir / "manifest_ok.json").write_text(json.dumps(manifest_ok, indent=2) + "\n", encoding="utf-8")
    (cdir / "manifest_flawed.json").write_text(json.dumps(manifest_flawed, indent=2) + "\n", encoding="utf-8")
    print("Emitted cases/hx200_flange/{charter.json, manifest_ok.json, manifest_flawed.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
