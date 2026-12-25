#!/usr/bin/env python3
"""Direct OpenCASCADE STEP geometry extractor powered by system `freecadcmd` (v2 — named STEP parts).

Extracts verifiable geometric facts directly from a `.step` / `.stp` file with zero
third-party Python packages:
  - File SHA-256 provenance
  - Real STEP PRODUCT part names via `FreeCAD` + `Import.insert` (fallback to `Part.read`)
  - Solid count, invalid solid count (`isValid()`), total/min/max volume, assembly bbox (mm & um)
  - Exact 3D static collisions with part names, volumes, and coordinates
  - Disconnected / floating fragments by exact STEP part name, `min_gap_mm`, and coordinates

Fail-closed: never fabricates `collisions=0` if FreeCAD/OCCT is missing or fails.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "engcert.step_evidence.v3"

_FREECAD_WORKER_CODE = r'''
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
eps_coll = float(cfg.get("aabb_eps_mm", 1e-3))
allowed_pairs = {
    (min(int(a), int(b)), max(int(a), int(b)))
    for a, b in cfg.get("allowed_pairs", [])
}

t0 = time.perf_counter()

solids = []
raw_names = []
doc = FreeCAD.newDocument("engcert_step_audit")
try:
    Import.insert(step_path, doc.Name)
    leaves = [
        o for o in doc.Objects
        if hasattr(o, "Shape") and o.Shape and o.Shape.Solids
        and o.TypeId in ("Part::Feature", "PartDesign::Body")
    ]
    for obj in leaves:
        gpl = obj.getGlobalPlacement()
        parent_pl = gpl.multiply(obj.Placement.inverse())
        world_shape = obj.Shape.copy()
        if not parent_pl.isIdentity():
            world_shape.transformShape(parent_pl.toMatrix())
        obj_solids = list(world_shape.Solids)
        base_lbl = str(obj.Label or obj.Name or "Solid").strip()
        if len(obj_solids) == 1:
            solids.append(obj_solids[0])
            raw_names.append(base_lbl)
        else:
            for k, s in enumerate(obj_solids):
                solids.append(s)
                raw_names.append(f"{base_lbl}#{k}")
finally:
    try:
        FreeCAD.closeDocument(doc.Name)
    except Exception:
        pass

if not solids:
    shape = Part.read(step_path)
    solids = list(shape.Solids)
    raw_names = [f"Solid_{i}" for i in range(len(solids))]

# Ensure unique deterministic part names
seen_counts = {}
part_names = []
for nm in raw_names:
    cnt = seen_counts.get(nm, 0)
    seen_counts[nm] = cnt + 1
    part_names.append(nm if cnt == 0 else f"{nm}__{cnt + 1}")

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

total_vol = float(sum(vols))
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
else:
    bbox = None
    occt_metrics = {}

dist_cache = {}
collisions = []
allowed_skipped = 0

# Pass 1: exact 3D static collisions on strictly overlapping AABBs
for i in range(n):
    bi = bbs[i]
    for j in range(i + 1, n):
        bj = bbs[j]
        if (
            bi.XMin + eps_coll < bj.XMax
            and bj.XMin + eps_coll < bi.XMax
            and bi.YMin + eps_coll < bj.YMax
            and bj.YMin + eps_coll < bi.YMax
            and bi.ZMin + eps_coll < bj.ZMax
            and bj.ZMin + eps_coll < bi.ZMax
        ):
            d = float(solids[i].distToShape(solids[j])[0])
            dist_cache[(i, j)] = d
            if d < 1e-4:
                try:
                    inter = solids[i].common(solids[j])
                    ivol = float(inter.Volume)
                except Exception:
                    ivol = -1.0
                if ivol < 0.0:
                    collisions.append({
                        "solid_i": i,
                        "solid_j": j,
                        "part_i": part_names[i],
                        "part_j": part_names[j],
                        "volume_mm3": None,
                        "error": "boolean_common_failed",
                    })
                elif ivol > vol_tol:
                    if (i, j) in allowed_pairs:
                        allowed_skipped += 1
                    else:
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
result = {
    "total_solids": n,
    "invalid_solids": len(invalid_indices),
    "invalid_solid_indices": invalid_indices[:50],
    "total_volume_mm3": round(total_vol, 3),
    "bbox_mm": bbox,
    "occt_metrics": occt_metrics,
    "static_collisions": len(collisions),
    "collisions": collisions[:50],
    "allowed_collisions_skipped": allowed_skipped,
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


def extract_step_evidence(
    step_path: str | Path,
    *,
    vol_tol_mm3: float = 1e-3,
    contact_tol_mm: float = 0.20,
    allowed_pairs: list[tuple[int, int]] | None = None,
    cache_dir: str | Path | None = None,
    timeout_s: int = 300,
) -> dict[str, Any]:
    path = Path(step_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"STEP file not found: {path}")

    file_hash = sha256_file(path)
    norm_allowed = sorted((min(int(a), int(b)), max(int(a), int(b))) for a, b in (allowed_pairs or []))
    cache_key = hashlib.sha256(
        json.dumps(
            {
                "schema": SCHEMA_VERSION,
                "sha256": file_hash,
                "vol_tol_mm3": vol_tol_mm3,
                "contact_tol_mm": contact_tol_mm,
                "allowed_pairs": norm_allowed,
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
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if cached.get("sha256") == file_hash and cached.get("schema") == SCHEMA_VERSION:
                cached["path"] = str(path)
                cached["cached"] = True
                return cached

    freecad = shutil.which("freecadcmd") or shutil.which("FreeCADCmd")
    if not freecad:
        raise RuntimeError("`freecadcmd` not found on PATH; cannot run OpenCASCADE STEP audit (fail-closed).")

    with tempfile.TemporaryDirectory(prefix="engcert_step_") as tmpdir:
        tmp = Path(tmpdir)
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
                    "allowed_pairs": norm_allowed,
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [freecad, str(script_path), str(cfg_path), str(out_path)],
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
        "vol_tol_mm3": vol_tol_mm3,
        "contact_tol_mm": contact_tol_mm,
        "cached": False,
        **raw,
    }
    if cache_file is not None:
        cache_file.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Direct OpenCASCADE STEP geometry extractor (named parts).")
    parser.add_argument("step_file", help="Path to .step / .stp file.")
    parser.add_argument("--vol-tol", type=float, default=1e-3, help="Collision volume threshold in mm^3.")
    parser.add_argument("--contact-tol", type=float, default=0.20, help="Strict contact gap threshold in mm.")
    parser.add_argument("--cache-dir", default=None, help="Optional cache directory keyed by STEP SHA-256.")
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
