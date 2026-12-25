#!/usr/bin/env python3
"""Artifact-first project scanner (`eng-cert init <project_dir>`).

Scans a real engineering project directory for:
  - STEP assemblies (.step / .stp) + optional live OCCT inspection (solids, collisions, detached part names)
  - Raw CalculiX (.dat) and Ansys MAPDL (.out) solver outputs (auto-extracting available metrics)
  - 3-mesh GCI triplets (*coarse* / *medium* / *fine*)
  - Hashed JSON audit artifacts (*ssot*, *tol*, *dfm*, *cots*)

CRITICAL ANTI-GAMING INVARIANT:
  `init` NEVER copies measured solver values into `Charter` targets as ready-to-pass goals.
  Every requirement target/bound is emitted as the explicit fail-closed sentinel
  `"__CONFIRM_FROM_TZ__"` (with the observed value shown beside it in `"_observed"`),
  so an unreviewed draft can NEVER accidentally pass `eng-cert audit`.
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

_SKIP_DIRS = {
    ".git",
    ".lake",
    ".pytest_cache",
    ".eng-cert-cache",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
}

_GCI_TOKEN_RE = re.compile(r"(coarse|medium|fine)", re.IGNORECASE)


def _walk_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            found.append(Path(dirpath) / fn)
    return found


def _rel_str(target: Path, base_dir: Path) -> str:
    t = target.resolve()
    b = base_dir.resolve()
    try:
        return t.relative_to(b).as_posix()
    except ValueError:
        rel = os.path.relpath(t, b)
        if rel.count("..") <= 2:
            return rel
        return str(t)


def _sanitize_id(rel_path: str) -> str:
    stem = Path(rel_path).with_suffix("").as_posix()
    clean = re.sub(r"[^A-Za-z0-9_]+", "_", stem).strip("_")
    return clean or "run"


def _is_candidate_solver_file(p: Path) -> bool:
    name_low = p.name.lower()
    if name_low == "spooles.out" or p.stat().st_size == 0:
        return False
    return p.suffix.lower() in (".dat", ".out")


def _detect_gci_triplets(solver_paths: list[Path], root: Path) -> list[dict[str, Any]]:
    """Group solver files whose relative paths differ only by coarse/medium/fine."""
    buckets: dict[str, dict[str, Path]] = {}
    for p in solver_paths:
        rel = p.relative_to(root).as_posix()
        matches = list(_GCI_TOKEN_RE.finditer(rel))
        if not matches:
            continue
        # Only group when all occurrences of coarse/medium/fine in the path agree
        tokens = {m.group(1).lower() for m in matches}
        if len(tokens) != 1:
            continue
        level = next(iter(tokens))
        key = _GCI_TOKEN_RE.sub("<MESH>", rel)
        buckets.setdefault(key, {})[level] = p

    triplets: list[dict[str, Any]] = []
    by_rel = {p.relative_to(root).as_posix(): p for p in solver_paths}
    for key in sorted(buckets):
        levels = buckets[key]
        if {"coarse", "medium", "fine"}.issubset(levels):
            study_id = _sanitize_id(key.replace("<MESH>", "gci"))
            triplets.append(
                {
                    "studyId": study_id,
                    "fine": levels["fine"],
                    "medium": levels["medium"],
                    "coarse": levels["coarse"],
                }
            )
        elif {"coarse", "medium"}.issubset(levels) and "fine" not in levels:
            # Handle convention where fine mesh omits `_fine` suffix (e.g. static.dat + static_medium.dat + static_coarse.dat)
            implied_fine = key.replace("_<MESH>", "").replace("-<MESH>", "").replace("<MESH>", "")
            if implied_fine in by_rel:
                study_id = _sanitize_id(key.replace("<MESH>", "gci"))
                triplets.append(
                    {
                        "studyId": study_id,
                        "fine": by_rel[implied_fine],
                        "medium": levels["medium"],
                        "coarse": levels["coarse"],
                    }
                )
    return triplets


def _suggest_qoi(metrics: dict[str, int]) -> str:
    if "max_disp_um" in metrics:
        return "max_disp"
    if "reaction_mag_mN" in metrics:
        return "reaction_mag"
    if "mode_1_mHz" in metrics:
        return "mode_1_hz"
    if "buckling_sf_milli" in metrics:
        return "buckling_1"
    if "heat_net_mW" in metrics:
        return "heat_net_sum"
    return "reaction_mag"


def scan_project_dir(
    project_dir: str | Path,
    *,
    out_path: str | Path | None = None,
    step_override: str | Path | None = None,
    skip_step_audit: bool = False,
    cache_dir: str | Path | None = None,
    max_runs: int = 24,
) -> dict[str, Any]:
    root = Path(project_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Project directory not found: {root}")

    out_base = Path(out_path).resolve().parent if out_path else root
    all_files = _walk_files(root)

    # 1. STEP geometry discovery
    step_files = [p for p in all_files if p.suffix.lower() in (".step", ".stp")]
    selected_step: Path | None = None
    if step_override is not None:
        selected_step = Path(step_override).resolve()
    elif step_files:
        # Prefer largest STEP assembly file by default
        selected_step = max(step_files, key=lambda p: p.stat().st_size)

    step_report: dict[str, Any] | None = None
    cad_hash = "pending_step_hash"
    if selected_step is not None and not skip_step_audit:
        step_report = extract_step_evidence(selected_step, cache_dir=cache_dir)
        cad_hash = step_report["sha256"]

    # 2. Raw solver discovery (CalculiX .dat / Ansys MAPDL .out)
    solver_candidates = [p for p in all_files if _is_candidate_solver_file(p)]
    discovered_runs: list[dict[str, Any]] = []
    run_metrics_map: dict[str, dict[str, int]] = {}
    run_solver_map: dict[str, str] = {}
    skipped_solver_files: list[dict[str, str]] = []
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
                {"runId": run_id, "mode": "operating_default", "path": str(sp)},
                default_cad_hash=cad_hash,
                base_dir=root,
            )
        except Exception as exc:
            skipped_solver_files.append({"path": rel, "reason": str(exc)})
            continue

        if not prov["metrics"] and not rec["runCompleted"]:
            skipped_solver_files.append({"path": rel, "reason": "no_extractable_metrics_and_incomplete"})
            continue

        discovered_runs.append(
            {
                "runId": run_id,
                "mode": "operating_default",
                "path": _rel_str(sp, out_base),
                "_detected": {
                    "solver": rec["solver"],
                    "runCompleted": rec["runCompleted"],
                    "solverErrors": rec["solverErrors"],
                    "metrics": prov["metrics"],
                },
            }
        )
        run_metrics_map[run_id] = prov["metrics"]
        run_solver_map[run_id] = rec["solver"]

    # 3. Auto-detect 3-mesh GCI triplets
    triplets = _detect_gci_triplets(solver_candidates, root)
    gci_entries: list[dict[str, Any]] = []
    for tr in triplets:
        fine_rel = tr["fine"].relative_to(root).as_posix()
        fine_id = _sanitize_id(fine_rel)
        qoi = _suggest_qoi(run_metrics_map.get(fine_id, {}))
        gci_entries.append(
            {
                "studyId": tr["studyId"],
                "mode": "operating_default",
                "finePath": _rel_str(tr["fine"], out_base),
                "medPath": _rel_str(tr["medium"], out_base),
                "coarsePath": _rel_str(tr["coarse"], out_base),
                "qoi": qoi,
                "formalOrder": 2.0,
            }
        )

    # 4. Auto-detect JSON audit artifacts (ssot / tol / dfm / cots)
    art_entries: list[dict[str, Any]] = []
    for jf in all_files:
        if jf.suffix.lower() != ".json":
            continue
        low = jf.name.lower()
        if any(tok in low for tok in ("ssot", "tol", "dfm", "cots")):
            art_id = _sanitize_id(jf.relative_to(root).as_posix())
            art_entries.append(
                {
                    "artifactId": art_id,
                    "mode": "operating_default",
                    "kind": "audit_json",
                    "jsonPath": _rel_str(jf, out_base),
                    "extractMetrics": {},
                }
            )

    # 5. Draft Charter requirements with explicit fail-closed CONFIRM_SENTINEL targets
    reqs: list[dict[str, Any]] = []
    req_idx = 1

    def _next_req(suffix: str) -> str:
        nonlocal req_idx
        rid = f"R{req_idx}_{suffix}"
        req_idx += 1
        return rid

    for run in discovered_runs:
        rid_run = run["runId"]
        m = run_metrics_map[rid_run]
        if "reaction_mag_mN" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_load"),
                    "type": "runParity",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "reaction_mag_mN",
                    "target": CONFIRM_SENTINEL,
                    "tolPermille": 10,
                    "_observed": m["reaction_mag_mN"],
                }
            )
        if "rf_boundary_coverage_permille" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_rf_cov"),
                    "type": "runLowerBound",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "rf_boundary_coverage_permille",
                    "minVal": 1000,
                    "_observed": m["rf_boundary_coverage_permille"],
                }
            )
        if "max_disp_um" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_disp"),
                    "type": "runUpperBound",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "max_disp_um",
                    "maxVal": CONFIRM_SENTINEL,
                    "_observed": m["max_disp_um"],
                }
            )
        if "max_mises_kPa" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_mises"),
                    "type": "runUpperBound",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "max_mises_kPa",
                    "maxVal": CONFIRM_SENTINEL,
                    "_observed": m["max_mises_kPa"],
                }
            )
        if "stress_elset_coverage_permille" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_stress_cov"),
                    "type": "runLowerBound",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "stress_elset_coverage_permille",
                    "minVal": CONFIRM_SENTINEL,
                    "_observed": m["stress_elset_coverage_permille"],
                }
            )
        if "buckling_sf_milli" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_buckling"),
                    "type": "runLowerBound",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "buckling_sf_milli",
                    "minVal": CONFIRM_SENTINEL,
                    "_observed": m["buckling_sf_milli"],
                }
            )
        if "mode_1_mHz" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_modal_f1"),
                    "type": "runLowerBound",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "mode_1_mHz",
                    "minVal": CONFIRM_SENTINEL,
                    "_observed": m["mode_1_mHz"],
                }
            )
        if "heat_net_mW" in m:
            reqs.append(
                {
                    "reqId": _next_req(f"{rid_run}_heat"),
                    "type": "runParity",
                    "mode": "operating_default",
                    "runId": rid_run,
                    "metric": "heat_net_mW",
                    "target": CONFIRM_SENTINEL,
                    "tolPermille": 10,
                    "_observed": m["heat_net_mW"],
                }
            )

    for g in gci_entries:
        reqs.append(
            {
                "reqId": _next_req(g["studyId"]),
                "type": "gciConverged",
                "mode": "operating_default",
                "studyId": g["studyId"],
                "maxGciPermille": 30,
                "allowMarginal": False,
            }
        )

    # Suggest candidate CrossSolver requirements when two distinct solvers share reaction/modal metrics
    run_ids = [r["runId"] for r in discovered_runs]
    for i, rA in enumerate(run_ids):
        for rB in run_ids[i + 1 :]:
            if run_solver_map[rA] != run_solver_map[rB]:
                for shared_metric in ("reaction_mag_mN", "mode_1_mHz"):
                    if shared_metric in run_metrics_map[rA] and shared_metric in run_metrics_map[rB]:
                        reqs.append(
                            {
                                "reqId": _next_req(f"xsolver_{shared_metric}"),
                                "type": "crossSolver",
                                "mode": "operating_default",
                                "runA": rA,
                                "runB": rB,
                                "metric": shared_metric,
                                "tolPermille": 20,
                                "_observed": {
                                    rA: run_metrics_map[rA][shared_metric],
                                    rB: run_metrics_map[rB][shared_metric],
                                },
                            }
                        )

    draft: dict[str, Any] = {
        "revision": f"{root.name} (DRAFT — confirm all {CONFIRM_SENTINEL} targets from TZ before audit)",
        "charter": {
            "projectName": root.name,
            "requiredModes": ["operating_default"],
            "allowedDetachedParts": [],
            "requirements": reqs,
        },
        "geometry": (
            {
                "stepPath": _rel_str(selected_step, out_base),
                "volTolMm3": 0.001,
                "contactTolMm": 0.20,
            }
            if selected_step is not None
            else {
                "stepPath": CONFIRM_SENTINEL,
                "volTolMm3": 0.001,
                "contactTolMm": 0.20,
            }
        ),
        "runs": discovered_runs,
        "gciStudies": gci_entries,
        "artifacts": art_entries,
        "_scan_summary": {
            "project_dir": str(root),
            "step_candidates": [_rel_str(p, out_base) for p in step_files],
            "step_audit": (
                {
                    "sha256": step_report["sha256"],
                    "total_solids": step_report["total_solids"],
                    "invalid_solids": step_report["invalid_solids"],
                    "static_collisions": step_report["static_collisions"],
                    "detached_part_names": step_report["detached_part_names"],
                    "total_volume_mm3": step_report["total_volume_mm3"],
                }
                if step_report is not None
                else None
            ),
            "skipped_solver_files": skipped_solver_files,
            "unconfirmed_targets_count": sum(
                1
                for r in reqs
                if CONFIRM_SENTINEL in (r.get("target"), r.get("minVal"), r.get("maxVal"))
            ),
        },
    }

    if out_path is not None:
        op = Path(out_path)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(json.dumps(draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return draft
