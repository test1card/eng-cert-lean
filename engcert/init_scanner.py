#!/usr/bin/env python3
"""Hardened artifact-first project scanner (`eng-cert init <project_dir> --out-dir <dir>`).

Emits THREE physically separated files (eliminating the "copy _observed into TZ" bias):
  1. `charter.draft.json`  — pure frozen-format Charter with `__CONFIRM_FROM_TZ__` sentinels and ZERO observed solver numbers!
  2. `manifest.draft.json` — discovered STEP, solver runs, GCI triplets, and RKD SSOT JSONs.
  3. `scan_report.json`    — separate diagnostic report showing observed solver values & STEP audit findings.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from engcert.fem_extractor import extract_solver_run
from engcert.step_extractor import extract_step_evidence

CONFIRM_SENTINEL = "__CONFIRM_FROM_TZ__"

_SKIP_DIRS = {".git", ".lake", ".pytest_cache", ".eng-cert-cache", "__pycache__", "node_modules", ".venv", "venv"}
_GCI_TOKEN_RE = re.compile(r"(coarse|medium|fine)", re.IGNORECASE)


def _walk_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            found.append(Path(dirpath) / fn)
    return found


def _rel_str(target: Path, base_dir: Path) -> str:
    t, b = target.resolve(), base_dir.resolve()
    try:
        return t.relative_to(b).as_posix()
    except ValueError:
        rel = os.path.relpath(t, b)
        return rel if rel.count("..") <= 2 else str(t)


def _sanitize_id(rel_path: str) -> str:
    stem = Path(rel_path).with_suffix("").as_posix()
    return re.sub(r"[^A-Za-z0-9_]+", "_", stem).strip("_") or "run"


def _is_candidate_solver_file(p: Path) -> bool:
    return p.name.lower() != "spooles.out" and p.stat().st_size > 0 and p.suffix.lower() in (".dat", ".out")


def _detect_gci_triplets(solver_paths: list[Path], root: Path) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Path]] = {}
    for p in solver_paths:
        rel = p.relative_to(root).as_posix()
        matches = list(_GCI_TOKEN_RE.finditer(rel))
        if not matches:
            continue
        tokens = {m.group(1).lower() for m in matches}
        if len(tokens) != 1:
            continue
        key = _GCI_TOKEN_RE.sub("<MESH>", rel)
        buckets.setdefault(key, {})[next(iter(tokens))] = p

    triplets: list[dict[str, Any]] = []
    by_rel = {p.relative_to(root).as_posix(): p for p in solver_paths}
    for key in sorted(buckets):
        levels = buckets[key]
        if {"coarse", "medium", "fine"}.issubset(levels):
            triplets.append({"studyId": _sanitize_id(key.replace("<MESH>", "gci")), "fine": levels["fine"], "medium": levels["medium"], "coarse": levels["coarse"]})
        elif {"coarse", "medium"}.issubset(levels) and "fine" not in levels:
            implied = key.replace("_<MESH>", "").replace("-<MESH>", "").replace("<MESH>", "")
            if implied in by_rel:
                triplets.append({"studyId": _sanitize_id(key.replace("<MESH>", "gci")), "fine": by_rel[implied], "medium": levels["medium"], "coarse": levels["coarse"]})
    return triplets


def scan_project_dir(
    project_dir: str | Path,
    *,
    out_dir: str | Path,
    step_override: str | Path | None = None,
    unit_system: str = "MM_N_tonne_s",
    skip_step_audit: bool = False,
    cache_dir: str | Path | None = None,
    max_runs: int = 24,
) -> dict[str, Any]:
    root = Path(project_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Project directory not found: {root}")
    odir = Path(out_dir).resolve()
    odir.mkdir(parents=True, exist_ok=True)

    all_files = _walk_files(root)
    step_files = [p for p in all_files if p.suffix.lower() in (".step", ".stp")]
    selected_step = Path(step_override).resolve() if step_override else (max(step_files, key=lambda p: p.stat().st_size) if step_files else None)

    step_report = extract_step_evidence(selected_step, cache_dir=cache_dir) if (selected_step and not skip_step_audit) else None

    solver_candidates = [p for p in all_files if _is_candidate_solver_file(p)]
    manifest_runs: list[dict[str, Any]] = []
    observed_runs: dict[str, Any] = {}
    run_solver_map: dict[str, str] = {}
    used_ids: set[str] = set()

    for sp in solver_candidates[:max_runs]:
        rel = sp.relative_to(root).as_posix()
        base_id = _sanitize_id(rel)
        run_id = base_id
        idx = 2
        while run_id in used_ids:
            run_id = f"{base_id}_{idx}"
            idx += 1
        used_ids.add(run_id)
        try:
            rec, prov = extract_solver_run(
                {"runId": run_id, "mode": "operating_default", "unitSystem": unit_system, "path": str(sp)},
                base_dir=root,
            )
        except Exception:
            continue
        if not prov["metrics"] and not rec["runCompleted"]:
            continue

        # Auto-discover sibling mesh_manifest.json if present
        mm_cand = sp.with_name(f"{sp.stem}_mesh_manifest.json")
        run_entry: dict[str, Any] = {
            "runId": run_id,
            "mode": "operating_default",
            "unitSystem": unit_system,
            "path": _rel_str(sp, odir),
            "meshManifestPath": _rel_str(mm_cand, odir) if mm_cand.is_file() else CONFIRM_SENTINEL,
        }
        manifest_runs.append(run_entry)
        observed_runs[run_id] = {"solver": rec["solver"], "runCompleted": rec["runCompleted"], "metrics": prov["metrics"]}
        run_solver_map[run_id] = rec["solver"]

    triplets = _detect_gci_triplets(solver_candidates, root)
    manifest_gcis: list[dict[str, Any]] = []
    for tr in triplets:
        fine_id = _sanitize_id(tr["fine"].relative_to(root).as_posix())
        m = observed_runs.get(fine_id, {}).get("metrics", {})
        qoi = "max_disp_um" if "max_disp_um" in m else ("heat_net_mW" if "heat_net_mW" in m else "mode_1_mHz")
        mm_cand = tr["fine"].with_name(f"{tr['fine'].stem}_mesh_manifest.json")
        manifest_gcis.append({
            "studyId": tr["studyId"],
            "mode": "operating_default",
            "unitSystem": unit_system,
            "qoiKey": qoi,
            "formalOrder": 2.0,
            "finePath": _rel_str(tr["fine"], odir),
            "medPath": _rel_str(tr["medium"], odir),
            "coarsePath": _rel_str(tr["coarse"], odir),
            "meshManifestPath": _rel_str(mm_cand, odir) if mm_cand.is_file() else CONFIRM_SENTINEL,
        })

    # Auto-detect raw-table RKD SSOT JSON packages
    manifest_rkd: list[dict[str, Any]] = []
    for jf in all_files:
        if jf.suffix.lower() == ".json" and "ssot_package" in jf.name.lower():
            manifest_rkd.append({
                "packageId": _sanitize_id(jf.relative_to(root).as_posix()),
                "ssotPackagePath": _rel_str(jf, odir),
            })

    # Build CLEAN charter.draft.json with ZERO _observed numbers!
    reqs: list[dict[str, Any]] = []
    req_idx = 1

    def _next_req(suffix: str) -> str:
        nonlocal req_idx
        rid = f"R{req_idx}_{suffix}"
        req_idx += 1
        return rid

    for run in manifest_runs:
        rid = run["runId"]
        m = observed_runs[rid]["metrics"]
        reqs.append({"reqId": _next_req(f"{rid}_units"), "type": "runUnitSystem", "mode": "operating_default", "runId": rid, "expectedUnits": unit_system})
        if "reaction_mag_mN" in m:
            reqs.append({"reqId": _next_req(f"{rid}_load"), "type": "runParity", "mode": "operating_default", "runId": rid, "metric": "reaction_mag_mN", "target": CONFIRM_SENTINEL, "absTol": 0, "relTolPermille": 10})
        if "rf_boundary_coverage_permille" in m:
            reqs.append({"reqId": _next_req(f"{rid}_rf_cov"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "rf_boundary_coverage_permille", "minVal": 1000})
        if "max_disp_um" in m:
            reqs.append({"reqId": _next_req(f"{rid}_disp"), "type": "runUpperBound", "mode": "operating_default", "runId": rid, "metric": "max_disp_um", "maxVal": CONFIRM_SENTINEL})
        if "max_mises_kPa" in m:
            reqs.append({"reqId": _next_req(f"{rid}_mises"), "type": "runUpperBound", "mode": "operating_default", "runId": rid, "metric": "max_mises_kPa", "maxVal": CONFIRM_SENTINEL})
        if "stress_elset_coverage_permille" in m:
            reqs.append({"reqId": _next_req(f"{rid}_stress_cov"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "stress_elset_coverage_permille", "minVal": CONFIRM_SENTINEL})
        if "mode_1_mHz" in m:
            reqs.append({"reqId": _next_req(f"{rid}_modal_f1"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "mode_1_mHz", "minVal": CONFIRM_SENTINEL})
        if "buckling_sf_milli" in m:
            reqs.append({"reqId": _next_req(f"{rid}_buckling"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "buckling_sf_milli", "minVal": CONFIRM_SENTINEL})
            reqs.append({"reqId": _next_req(f"{rid}_no_neg_buckle"), "type": "runUpperBound", "mode": "operating_default", "runId": rid, "metric": "has_negative_buckling", "maxVal": 0})
        if "heat_net_mW" in m:
            reqs.append({"reqId": _next_req(f"{rid}_heat"), "type": "runParity", "mode": "operating_default", "runId": rid, "metric": "heat_net_mW", "target": CONFIRM_SENTINEL, "absTol": 50, "relTolPermille": 10})

    for g in manifest_gcis:
        fine_id = _sanitize_id(Path(g["finePath"]).name)
        reqs.append({
            "reqId": _next_req(g["studyId"]),
            "type": "gciConverged",
            "mode": "operating_default",
            "studyId": g["studyId"],
            "targetRunId": CONFIRM_SENTINEL,
            "qoiKey": g["qoiKey"],
            "formalOrderMilli": int(round(g["formalOrder"] * 1000)),
            "maxGciPermille": 30,
            "allowMarginal": False,
        })

    for rkd in manifest_rkd:
        reqs.append({
            "reqId": _next_req(f"rkd_{rkd['packageId']}"),
            "type": "rkdPackage",
            "mode": "rkd_eskd",
            "packageId": rkd["packageId"],
            "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": True, "allowedStandards": []},
        })

    req_modes = sorted({r["mode"] for r in reqs}) or ["operating_default"]
    charter_draft = {
        "projectName": root.name,
        "requiredModes": req_modes,
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "requirements": reqs,
    }
    manifest_draft = {
        "revision": f"{root.name} (draft)",
        "geometry": {
            "stepPath": _rel_str(selected_step, odir) if selected_step else CONFIRM_SENTINEL,
            "volTolMm3": 0.001,
            "contactTolMm": 0.20,
        },
        "runs": manifest_runs,
        "gciStudies": manifest_gcis,
        "rkdPackages": manifest_rkd,
        "artifacts": [],
    }
    scan_report = {
        "project_dir": str(root),
        "step_candidates": [_rel_str(p, odir) for p in step_files],
        "step_audit": step_report,
        "observed_runs": observed_runs,
        "unconfirmed_charter_fields": sum(
            1 for r in reqs if CONFIRM_SENTINEL in r.values()
        ),
    }

    charter_file = odir / "charter.draft.json"
    manifest_file = odir / "manifest.draft.json"
    report_file = odir / "scan_report.json"
    charter_file.write_text(json.dumps(charter_draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest_file.write_text(json.dumps(manifest_draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report_file.write_text(json.dumps(scan_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "charter_path": str(charter_file),
        "manifest_path": str(manifest_file),
        "scan_report_path": str(report_file),
        "runs_found": len(manifest_runs),
        "gci_triplets_found": len(manifest_gcis),
        "rkd_packages_found": len(manifest_rkd),
        "unconfirmed_charter_fields": scan_report["unconfirmed_charter_fields"],
    }
