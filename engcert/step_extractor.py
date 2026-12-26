#!/usr/bin/env python3
"""Hardened OpenCASCADE STEP geometry extractor powered by isolated `freecadcmd` (v4.3).

Closes all Red-Team STEP TCB findings:
  - Isolates `FREECAD_USER_HOME` / `XDG_*` in a fresh temp dir.
  - Handles `Part::Feature`, `PartDesign::Body`, and `App::Link` (with safe global placement fallback).
  - Counts BOTH unclosed `TopoDS_Shell`s AND stray free shells/faces on mixed shapes as `invalid_solids`.
  - Collision-free unique part-name reservation (prevents `Part`, `Part`, `Part__2` dict overwrite).
  - Emits ALL collisions (ZERO `[:100]` truncation!) + explicit `boolean_errors` counter.
  - Self-verifying cache digest (tampered cache entries are discarded and recomputed).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "engcert.step_evidence.v4.3"

_FREECAD_WORKER_CODE = r'''
from decimal import Decimal
from fractions import Fraction
import json
import math
import sys
import time
from collections import deque
import FreeCAD
import Import
import Part

cfg_path = sys.argv[-2]
out_path = sys.argv[-1]
cfg = json.loads(open(cfg_path, "r", encoding="utf-8").read())

step_path = cfg["step_path"]
vol_tol = float(cfg["vol_tol_mm3"])
contact_tol = float(cfg["contact_tol_mm"])

try:
    p_hstep = FreeCAD.ParamGet("User parameter:BaseApp/Preferences/Mod/Import/hSTEP")
    p_hstep.SetBool("ReadShapeCompoundMode", False)
    p_imp = FreeCAD.ParamGet("User parameter:BaseApp/Preferences/Mod/Import")
    p_imp.SetBool("ExpandCompound", True)
    p_imp.SetBool("UseLinkGroup", False)
    p_doc = FreeCAD.ParamGet("User parameter:BaseApp/Preferences/Document")
    p_doc.SetBool("DuplicateLabels", True)
except Exception:
    pass

t0 = time.perf_counter()

solids = []
raw_names = []
unclosed_shell_parts = []

doc = FreeCAD.newDocument("engcert_step_audit")
try:
    Import.insert(step_path, doc.Name)

    def _collect_shape(world_shape, base_lbl):
        obj_solids = list(world_shape.Solids)
        all_shells = list(getattr(world_shape, "Shells", []))
        all_faces = list(getattr(world_shape, "Faces", []))
        if obj_solids:
            if len(obj_solids) == 1:
                solids.append(obj_solids[0])
                raw_names.append(base_lbl)
            else:
                for k, s in enumerate(obj_solids):
                    solids.append(s)
                    raw_names.append(f"{base_lbl}#{k}")
            # P1 fix: also catch stray free shells/faces mixed alongside solids!
            solid_shell_cnt = sum(len(s.Shells) for s in obj_solids)
            solid_face_cnt = sum(len(s.Faces) for s in obj_solids)
            if len(all_shells) > solid_shell_cnt or len(all_faces) > solid_face_cnt:
                unclosed_shell_parts.append({
                    "part_name": base_lbl,
                    "stray_shells": max(0, len(all_shells) - solid_shell_cnt),
                    "stray_faces": max(0, len(all_faces) - solid_face_cnt),
                })
        elif all_shells or all_faces:
            unclosed_shell_parts.append({
                "part_name": base_lbl,
                "n_shells": len(all_shells),
                "n_faces": len(all_faces),
            })

    for obj in doc.Objects:
        tid = getattr(obj, "TypeId", "")
        if tid in ("Part::Feature", "PartDesign::Body"):
            sh = getattr(obj, "Shape", None)
            if sh is None or sh.isNull():
                continue
            gpl = obj.getGlobalPlacement()
            parent_pl = gpl.multiply(obj.Placement.inverse())
            wsh = sh.copy()
            if not parent_pl.isIdentity():
                wsh.transformShape(parent_pl.toMatrix())
            base_lbl = str(obj.Label or obj.Name or "Solid").strip()
            _collect_shape(wsh, base_lbl)
        elif tid == "App::Link":
            linked = getattr(obj, "LinkedObject", None)
            if linked is not None and hasattr(linked, "Shape") and linked.Shape and not linked.Shape.isNull():
                # P1 fix: App::Link in FreeCAD 1.1.4 may not expose getGlobalPlacement()
                gpl_fn = getattr(obj, "getGlobalPlacement", None)
                gpl = gpl_fn() if callable(gpl_fn) else getattr(obj, "Placement", FreeCAD.Placement())
                wsh = linked.Shape.copy()
                if not gpl.isIdentity():
                    wsh.transformShape(gpl.toMatrix())
                base_lbl = str(obj.Label or obj.Name or "Link").strip()
                _collect_shape(wsh, base_lbl)
finally:
    try:
        FreeCAD.closeDocument(doc.Name)
    except Exception:
        pass

if not solids and not unclosed_shell_parts:
    shape = Part.read(step_path)
    solids = list(shape.Solids)
    raw_names = [f"Solid_{i}" for i in range(len(solids))]
    if not solids and (shape.Shells or shape.Faces):
        unclosed_shell_parts.append({
            "part_name": "RootShape",
            "n_shells": len(shape.Shells),
            "n_faces": len(shape.Faces),
        })

# P0-4 fix: collision-free unique name reservation (handles Part, Part, Part__2 cleanly!)
used_names = set()
part_names = []
for nm in raw_names:
    cand = nm
    suffix = 2
    while cand in used_names:
        cand = f"{nm}__{suffix}"
        suffix += 1
    used_names.add(cand)
    part_names.append(cand)

n = len(solids)
bbs = [s.BoundBox for s in solids]
vols = []
invalid_indices = []
for idx, s in enumerate(solids):
    if not s.isValid():
        invalid_indices.append(idx)
    try:
        vols.append(float(s.Volume))
    except Exception:
        vols.append(0.0)

def _scaled_int_bounds(val, scale_int):
    f = Fraction(Decimal(str(float(val)))) * scale_int
    return [math.floor(f), math.ceil(f)]


def _diff_scaled_bounds(hi_v, lo_v, scale_int):
    f = (Fraction(Decimal(str(float(hi_v)))) - Fraction(Decimal(str(float(lo_v))))) * scale_int
    return [math.floor(f), math.ceil(f)]


vol_fracs = [Fraction(Decimal(str(v))) for v in vols]
total_vol_frac = sum(vol_fracs, Fraction(0))
total_vol = float(total_vol_frac)
if n > 0:
    xmin = min(float(b.XMin) for b in bbs)
    xmax = max(float(b.XMax) for b in bbs)
    ymin = min(float(b.YMin) for b in bbs)
    ymax = max(float(b.YMax) for b in bbs)
    zmin = min(float(b.ZMin) for b in bbs)
    zmax = max(float(b.ZMax) for b in bbs)
    bbox = {
        "xmin": round(xmin, 3),
        "xmax": round(xmax, 3),
        "ymin": round(ymin, 3),
        "ymax": round(ymax, 3),
        "zmin": round(zmin, 3),
        "zmax": round(zmax, 3),
    }
    occt_metrics = {
        "bbox_x_um": int(round((xmax - xmin) * 1000.0)),
        "bbox_y_um": int(round((ymax - ymin) * 1000.0)),
        "bbox_z_um": int(round((zmax - zmin) * 1000.0)),
        "total_volume_mm3": int(round(total_vol)),
        "min_solid_volume_mm3": int(round(min(vols))),
        "max_solid_volume_mm3": int(round(max(vols))),
    }
    min_vf = min(vol_fracs)
    max_vf = max(vol_fracs)
    occt_metric_bounds = {
        "bbox_x_um": _diff_scaled_bounds(xmax, xmin, 1000),
        "bbox_y_um": _diff_scaled_bounds(ymax, ymin, 1000),
        "bbox_z_um": _diff_scaled_bounds(zmax, zmin, 1000),
        "total_volume_mm3": [math.floor(total_vol_frac), math.ceil(total_vol_frac)],
        "total_volume_milli_mm3": [math.floor(total_vol_frac * 1000), math.ceil(total_vol_frac * 1000)],
        "min_solid_volume_mm3": [math.floor(min_vf), math.ceil(min_vf)],
        "max_solid_volume_mm3": [math.floor(max_vf), math.ceil(max_vf)],
    }
else:
    bbox = None
    occt_metrics = {}
    occt_metric_bounds = {}

dist_cache = {}
collisions = []
boolean_errors = []

# Pass 1: exact 3D static collisions (eps=0.0; ZERO truncation!)
for i in range(n):
    bi = bbs[i]
    for j in range(i + 1, n):
        bj = bbs[j]
        if (
            bi.XMin <= bj.XMax
            and bj.XMin <= bi.XMax
            and bi.YMin <= bj.YMax
            and bj.YMin <= bi.YMax
            and bi.ZMin <= bj.ZMax
            and bj.ZMin <= bi.ZMax
        ):
            d = float(solids[i].distToShape(solids[j])[0])
            dist_cache[(i, j)] = d
            if d < 1e-4:
                try:
                    inter = solids[i].common(solids[j])
                    ivol = float(inter.Volume)
                except Exception as exc:
                    boolean_errors.append({
                        "solid_i": i,
                        "solid_j": j,
                        "part_i": part_names[i],
                        "part_j": part_names[j],
                        "error": str(exc),
                    })
                    continue
                if ivol < 0.0 or not math.isfinite(ivol):
                    boolean_errors.append({
                        "solid_i": i,
                        "solid_j": j,
                        "part_i": part_names[i],
                        "part_j": part_names[j],
                        "error": f"non_finite_or_negative_volume:{ivol}",
                    })
                elif ivol > vol_tol:
                    ib = inter.BoundBox
                    cx = round(0.5 * (float(ib.XMin) + float(ib.XMax)), 3)
                    cy = round(0.5 * (float(ib.YMin) + float(ib.YMax)), 3)
                    cz = round(0.5 * (float(ib.ZMin) + float(ib.ZMax)), 3)
                    collisions.append({
                        "solid_i": i,
                        "solid_j": j,
                        "part_i": part_names[i],
                        "part_j": part_names[j],
                        "volume_mm3": round(ivol, 5),
                        "volume_milli_mm3": int(math.ceil(ivol * 1000.0)),
                        "center_mm": [cx, cy, cz],
                    })

# Pass 2: strict contact connectivity graph (within contact_tol mm)
adj = [[] for _ in range(n)]
for i in range(n):
    bi = bbs[i]
    for j in range(i + 1, n):
        bj = bbs[j]
        if (
            bi.XMin - contact_tol <= bj.XMax
            and bj.XMin - contact_tol <= bi.XMax
            and bi.YMin - contact_tol <= bj.YMax
            and bj.YMin - contact_tol <= bi.YMax
            and bi.ZMin - contact_tol <= bj.ZMax
            and bj.ZMin - contact_tol <= bi.ZMax
        ):
            d = dist_cache.get((i, j))
            if d is None:
                d = float(solids[i].distToShape(solids[j])[0])
                dist_cache[(i, j)] = d
            if d <= contact_tol:
                adj[i].append(j)
                adj[j].append(i)

seen = [False] * n
components = []
for i in range(n):
    if not seen[i]:
        q = deque([i])
        seen[i] = True
        comp = []
        while q:
            u = q.popleft()
            comp.append(u)
            for v in adj[u]:
                if not seen[v]:
                    seen[v] = True
                    q.append(v)
        components.append(comp)

components.sort(key=lambda c: (sum(vols[k] for k in c), len(c)), reverse=True)
main_set = set(components[0]) if components else set()
detached_solids = [idx for comp in components[1:] for idx in comp]
detached_part_names = sorted(part_names[idx] for idx in detached_solids)

def _aabb_dist(b1, b2):
    dx = max(0.0, b1.XMin - b2.XMax, b2.XMin - b1.XMax)
    dy = max(0.0, b1.YMin - b2.YMax, b2.YMin - b1.YMax)
    dz = max(0.0, b1.ZMin - b2.ZMax, b2.ZMin - b1.ZMax)
    return math.sqrt(dx * dx + dy * dy + dz * dz)

detached_details = []
for idx in detached_solids[:40]:
    bi = bbs[idx]
    cx = round(0.5 * (float(bi.XMin) + float(bi.XMax)), 3)
    cy = round(0.5 * (float(bi.YMin) + float(bi.YMax)), 3)
    cz = round(0.5 * (float(bi.ZMin) + float(bi.ZMax)), 3)
    main_sorted = sorted(main_set, key=lambda m: _aabb_dist(bi, bbs[m]))
    best_d = float("inf")
    best_m = None
    for m in main_sorted:
        if _aabb_dist(bi, bbs[m]) >= best_d:
            break
        pair = (min(idx, m), max(idx, m))
        d = dist_cache.get(pair)
        if d is None:
            d = float(solids[idx].distToShape(solids[m])[0])
            dist_cache[pair] = d
        if d < best_d:
            best_d = d
            best_m = m
    detached_details.append({
        "solid_index": idx,
        "part_name": part_names[idx],
        "volume_mm3": round(vols[idx], 3),
        "center_mm": [cx, cy, cz],
        "min_gap_mm": round(best_d, 4) if math.isfinite(best_d) else None,
        "nearest_main_solid": best_m,
        "nearest_main_part": part_names[best_m] if best_m is not None else None,
    })

elapsed = time.perf_counter() - t0
total_invalid = len(invalid_indices) + len(unclosed_shell_parts)
result = {
    "total_solids": n,
    "invalid_solids": total_invalid,
    "invalid_solid_indices": invalid_indices,
    "unclosed_shell_parts": unclosed_shell_parts,
    "boolean_errors": len(boolean_errors),
    "boolean_error_details": boolean_errors,
    "total_volume_mm3": round(total_vol, 3),
    "bbox_mm": bbox,
    "occt_metrics": occt_metrics,
    "occt_metric_bounds": occt_metric_bounds,
    "part_volumes_mm3": {part_names[i]: round(vols[i], 3) for i in range(n)},
    "part_volumes_mm3_bounds": {part_names[i]: [math.floor(vol_fracs[i]), math.ceil(vol_fracs[i])] for i in range(n)},
    "part_volumes_milli_mm3_bounds": {part_names[i]: [math.floor(vol_fracs[i] * 1000), math.ceil(vol_fracs[i] * 1000)] for i in range(n)},
    "static_collisions": len(collisions),
    "collisions": collisions,
    "connected_components": [len(c) for c in components],
    "detached_fragments": len(detached_solids),
    "detached_solid_indices": sorted(int(x) for x in detached_solids),
    "detached_part_names": detached_part_names,
    "detached_details": detached_details,
    "elapsed_s": round(elapsed, 3),
}
open(out_path, "w", encoding="utf-8").write(json.dumps(result, indent=2) + "\n")
'''


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _detect_step_length_unit(step_path: Path) -> str:
    has_milli = False
    has_metre = False
    has_inch = False
    with step_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            up = line.upper()
            if "SI_UNIT" in up and ".METRE." in up:
                if ".MILLI." in up:
                    has_milli = True
                elif "($,.METRE.)" in up or "( $ , .METRE. )" in up:
                    has_metre = True
            if "CONVERSION_BASED_UNIT" in up and "INCH" in up:
                has_inch = True
    if has_inch:
        return "INCH"
    if has_milli:
        return "MILLIMETRE"
    if has_metre:
        return "METRE"
    return "UNKNOWN"


def _cache_payload_digest(data: dict[str, Any]) -> str:
    core = {k: v for k, v in data.items() if k not in ("path", "cached", "cache_digest")}
    return hashlib.sha256(json.dumps(core, sort_keys=True).encode("utf-8")).hexdigest()


def extract_step_evidence(
    step_path: str | Path,
    *,
    vol_tol_mm3: float = 1e-3,
    contact_tol_mm: float = 0.20,
    cache_dir: str | Path | None = None,
    timeout_s: int = 300,
) -> dict[str, Any]:
    path = Path(step_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"STEP file not found: {path}")
    if not math.isfinite(vol_tol_mm3) or vol_tol_mm3 < 0.0:
        raise ValueError(f"Invalid vol_tol_mm3: {vol_tol_mm3!r}")
    if not math.isfinite(contact_tol_mm) or contact_tol_mm < 0.0:
        raise ValueError(f"Invalid contact_tol_mm: {contact_tol_mm!r}")

    file_hash = sha256_file(path)
    step_unit = _detect_step_length_unit(path)
    cache_key = hashlib.sha256(
        json.dumps(
            {
                "schema": SCHEMA_VERSION,
                "sha256": file_hash,
                "vol_tol_mm3": vol_tol_mm3,
                "contact_tol_mm": contact_tol_mm,
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:24]

    cache_file: Path | None = None
    if cache_dir is not None:
        cdir = Path(cache_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        cache_file = cdir / f"step_{cache_key}.json"
        if cache_file.is_file():
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                # P0-4 fix: verify cache self-consistency & digest (reject tampered caches!)
                if (
                    isinstance(cached, dict)
                    and cached.get("sha256") == file_hash
                    and cached.get("schema") == SCHEMA_VERSION
                    and cached.get("vol_tol_mm3") == vol_tol_mm3
                    and cached.get("contact_tol_mm") == contact_tol_mm
                    and isinstance(cached.get("collisions"), list)
                    and cached.get("static_collisions") == len(cached["collisions"])
                    and cached.get("cache_digest") == _cache_payload_digest(cached)
                ):
                    cached["path"] = str(path)
                    cached["cached"] = True
                    return cached
            except Exception:
                pass

    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    if not freecad:
        raise RuntimeError("`freecadcmd` not found on PATH; cannot run OpenCASCADE STEP audit (fail-closed).")

    with tempfile.TemporaryDirectory(prefix="engcert_step_") as tmpdir:
        tmp = Path(tmpdir)
        iso_home = tmp / "fc_home"
        iso_home.mkdir()
        script_path = tmp / "worker.py"
        cfg_path = tmp / "cfg.json"
        out_path = tmp / "out.json"
        script_path.write_text(_FREECAD_WORKER_CODE, encoding="utf-8")
        cfg_path.write_text(
            json.dumps(
                {
                    "step_path": str(path),
                    "vol_tol_mm3": vol_tol_mm3,
                    "contact_tol_mm": contact_tol_mm,
                }
            ),
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["FREECAD_USER_HOME"] = str(iso_home)
        env["XDG_CONFIG_HOME"] = str(iso_home / ".config")
        env["XDG_DATA_HOME"] = str(iso_home / ".local" / "share")
        env["XDG_CACHE_HOME"] = str(iso_home / ".cache")

        proc = subprocess.run(
            [freecad, str(script_path), str(cfg_path), str(out_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0 or not out_path.is_file():
            raise RuntimeError(
                f"FreeCAD STEP audit failed (rc={proc.returncode}) on {path}:\n"
                f"STDOUT: {proc.stdout[-800:]}\nSTDERR: {proc.stderr[-800:]}"
            )
        raw = json.loads(out_path.read_text(encoding="utf-8"))

    evidence: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "path": str(path),
        "sha256": file_hash,
        "step_length_unit": step_unit,
        "vol_tol_mm3": vol_tol_mm3,
        "contact_tol_mm": contact_tol_mm,
        "cached": False,
        **raw,
    }
    evidence["cache_digest"] = _cache_payload_digest(evidence)
    if cache_file is not None:
        cache_file.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return evidence


_CLEARANCE_SCHEMA_VERSION = "engcert.step_clearance.v1"

_FREECAD_CLEARANCE_WORKER_CODE = r"""
import json, math, sys, time
from decimal import Decimal
from fractions import Fraction
import FreeCAD, Import, Part

cfg_path = sys.argv[-2]
out_path = sys.argv[-1]
cfg = json.loads(open(cfg_path, "r", encoding="utf-8").read())
step_path = cfg["step_path"]
group_a = list(cfg["group_a"])
group_b = list(cfg["group_b"])
vol_tol = float(cfg.get("vol_tol_mm3", 1e-3))

try:
    FreeCAD.Console.SetStatus("Console", "Log", False)
    FreeCAD.Console.SetStatus("Console", "Msg", False)
    FreeCAD.Console.SetStatus("Console", "Wrn", False)
except Exception:
    pass

t0 = time.perf_counter()
solids = []
raw_names = []

doc = FreeCAD.newDocument("engcert_step_clearance")
try:
    Import.insert(step_path, doc.Name)

    def _collect_shape(world_shape, base_lbl):
        obj_solids = list(world_shape.Solids)
        if obj_solids:
            if len(obj_solids) == 1:
                solids.append(obj_solids[0])
                raw_names.append(base_lbl)
            else:
                for k, s in enumerate(obj_solids):
                    solids.append(s)
                    raw_names.append(f"{base_lbl}#{k}")

    for obj in doc.Objects:
        tid = getattr(obj, "TypeId", "")
        if tid in ("Part::Feature", "PartDesign::Body"):
            sh = getattr(obj, "Shape", None)
            if sh is None or sh.isNull():
                continue
            gpl = obj.getGlobalPlacement()
            parent_pl = gpl.multiply(obj.Placement.inverse())
            wsh = sh.copy()
            if not parent_pl.isIdentity():
                wsh.transformShape(parent_pl.toMatrix())
            base_lbl = str(obj.Label or obj.Name or "Solid").strip()
            _collect_shape(wsh, base_lbl)
        elif tid == "App::Link":
            linked = getattr(obj, "LinkedObject", None)
            if linked is not None and hasattr(linked, "Shape") and linked.Shape and not linked.Shape.isNull():
                gpl_fn = getattr(obj, "getGlobalPlacement", None)
                gpl = gpl_fn() if callable(gpl_fn) else getattr(obj, "Placement", FreeCAD.Placement())
                wsh = linked.Shape.copy()
                if not gpl.isIdentity():
                    wsh.transformShape(gpl.toMatrix())
                base_lbl = str(obj.Label or obj.Name or "Link").strip()
                _collect_shape(wsh, base_lbl)
finally:
    try:
        FreeCAD.closeDocument(doc.Name)
    except Exception:
        pass

if not solids:
    shape = Part.read(step_path)
    solids = list(shape.Solids)
    raw_names = [f"Solid_{i}" for i in range(len(solids))]

used_names = set()
by_name = {}
for s, nm in zip(solids, raw_names):
    cand = nm
    suffix = 2
    while cand in used_names:
        cand = f"{nm}__{suffix}"
        suffix += 1
    used_names.add(cand)
    by_name[cand] = s

missing = [nm for nm in (group_a + group_b) if nm not in by_name]
if missing:
    res = {"ok": False, "error": "missing_parts", "missing": missing, "elapsed_s": round(time.perf_counter() - t0, 3)}
else:
    min_dist_mm = None
    collision = False
    closest_pair = None
    for na in group_a:
        sa = by_name[na]
        for nb in group_b:
            sb = by_name[nb]
            try:
                d = float(sa.distToShape(sb)[0])
            except Exception as exc:
                res = {"ok": False, "error": f"dist_error:{exc}", "elapsed_s": round(time.perf_counter() - t0, 3)}
                open(out_path, "w", encoding="utf-8").write(json.dumps(res, indent=2) + "\n")
                sys.exit(0)
            if d <= 1e-6:
                try:
                    cvol = float(sa.common(sb).Volume)
                    if cvol > vol_tol:
                        collision = True
                        d = 0.0
                except Exception:
                    collision = True
                    d = 0.0
            if min_dist_mm is None or d < min_dist_mm:
                min_dist_mm = d
                closest_pair = [na, nb]
    if min_dist_mm is None or not math.isfinite(min_dist_mm) or min_dist_mm < 0.0:
        res = {"ok": False, "error": "invalid_distance", "elapsed_s": round(time.perf_counter() - t0, 3)}
    else:
        if collision:
            min_um_floor = 0
            min_um_ceil = 0
            min_dist_mm = 0.0
        else:
            f_um = Fraction(Decimal(str(min_dist_mm))) * 1000
            min_um_floor = math.floor(f_um)
            min_um_ceil = math.ceil(f_um)
        res = {
            "ok": True,
            "collision": collision,
            "min_dist_mm": round(min_dist_mm, 6),
            "min_dist_um_floor": min_um_floor,
            "min_dist_um_ceil": min_um_ceil,
            "closest_pair": closest_pair,
            "elapsed_s": round(time.perf_counter() - t0, 3),
        }

open(out_path, "w", encoding="utf-8").write(json.dumps(res, indent=2) + "\n")
"""


def extract_step_group_clearance_um(
    step_path: str | Path,
    group_a: list[str],
    group_b: list[str],
    *,
    vol_tol_mm3: float = 1e-3,
    cache_dir: str | Path | None = None,
    timeout_s: int = 120,
) -> dict[str, Any]:
    """Triad 1.1 E1: Independently measure exact 3D B-Rep minimum clearance between `group_a` and `group_b`
    on the live STEP file using isolated FreeCAD/OpenCASCADE (`distToShape` + `common().Volume` collision check)."""
    path = Path(step_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"STEP file not found: {path}")
    ga = sorted(set(str(x).strip() for x in group_a if isinstance(x, str) and x.strip()))
    gb = sorted(set(str(x).strip() for x in group_b if isinstance(x, str) and x.strip()))
    if not ga or not gb or (set(ga) & set(gb)):
        return {"ok": False, "error": "invalid_or_overlapping_groups"}

    file_hash = sha256_file(path)
    pair_key = sorted([ga, gb])
    cache_key = hashlib.sha256(
        json.dumps(
            {
                "schema": _CLEARANCE_SCHEMA_VERSION,
                "sha256": file_hash,
                "pair": pair_key,
                "vol_tol_mm3": vol_tol_mm3,
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:24]

    cache_file: Path | None = None
    if cache_dir is not None:
        cdir = Path(cache_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        cache_file = cdir / f"step_clr_{cache_key}.json"
        if cache_file.is_file():
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                if (
                    isinstance(cached, dict)
                    and cached.get("schema") == _CLEARANCE_SCHEMA_VERSION
                    and cached.get("sha256") == file_hash
                    and cached.get("pair") == pair_key
                    and cached.get("vol_tol_mm3") == vol_tol_mm3
                    and cached.get("cache_digest") == _cache_payload_digest(cached)
                ):
                    cached["cached"] = True
                    return cached
            except Exception:
                pass

    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    if not freecad:
        raise RuntimeError("`freecadcmd` not found on PATH; cannot run live OCCT clearance re-verification (fail-closed).")

    with tempfile.TemporaryDirectory(prefix="engcert_step_clr_") as tmpdir:
        tmp = Path(tmpdir)
        iso_home = tmp / "fc_home"
        iso_home.mkdir()
        script_path = tmp / "clr_worker.py"
        cfg_path = tmp / "cfg.json"
        out_path = tmp / "out.json"
        script_path.write_text(_FREECAD_CLEARANCE_WORKER_CODE, encoding="utf-8")
        cfg_path.write_text(
            json.dumps(
                {
                    "step_path": str(path),
                    "group_a": ga,
                    "group_b": gb,
                    "vol_tol_mm3": vol_tol_mm3,
                }
            ),
            encoding="utf-8",
        )
        env = os.environ.copy()
        env["FREECAD_USER_HOME"] = str(iso_home)
        env["XDG_CONFIG_HOME"] = str(iso_home / ".config")
        env["XDG_DATA_HOME"] = str(iso_home / ".local" / "share")
        env["XDG_CACHE_HOME"] = str(iso_home / ".cache")
        proc = subprocess.run(
            [freecad, str(script_path), str(cfg_path), str(out_path)],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0 or not out_path.is_file():
            return {
                "ok": False,
                "error": f"freecad_rc_{proc.returncode}",
                "stderr": proc.stderr[-400:],
            }
        raw = json.loads(out_path.read_text(encoding="utf-8"))

    res: dict[str, Any] = {
        "schema": _CLEARANCE_SCHEMA_VERSION,
        "sha256": file_hash,
        "pair": pair_key,
        "vol_tol_mm3": vol_tol_mm3,
        "cached": False,
        **raw,
    }
    res["cache_digest"] = _cache_payload_digest(res)
    if cache_file is not None and res.get("ok") is True:
        cache_file.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hardened OpenCASCADE STEP geometry extractor (v4.3).")
    parser.add_argument("step_file", help="Path to .step / .stp file.")
    parser.add_argument("--vol-tol", type=float, default=1e-3, help="Collision volume threshold in mm^3.")
    parser.add_argument("--contact-tol", type=float, default=0.20, help="Strict contact gap threshold in mm.")
    parser.add_argument("--cache-dir", default=None, help="Optional self-verifying cache directory.")
    args = parser.parse_args(argv)
    ev = extract_step_evidence(
        args.step_file,
        vol_tol_mm3=args.vol_tol,
        contact_tol_mm=args.contact_tol,
        cache_dir=args.cache_dir,
    )
    print(json.dumps(ev, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
