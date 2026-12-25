#!/usr/bin/env python3
"""End-to-end domain-independent engineering audit pipeline (v3).

Strictly separates:
  - Frozen `Charter` (ALL targets, tolerances, bounds, required modes, explicit exceptions)
  - Raw `EvidencePackage` (ONLY extracted measurements + SHA-256 digests from STEP, FEM, GCI, Artifacts)
and runs the Lean 4 kernel against `EngCert.Spec` v3.
"""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from engcert.fem_extractor import extract_gci_study, extract_solver_run
from engcert.step_extractor import extract_step_evidence, sha256_file

ROOT = Path(__file__).resolve().parent.parent
VALID_GCI_STATUSES = {"pass", "marginal", "warn", "inconclusive", "reject"}


def _env_with_elan() -> dict[str, str]:
    env = os.environ.copy()
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.is_dir():
        env["PATH"] = f"{elan_bin}:{env.get('PATH', '')}"
    return env


def _lean_str(s: str) -> str:
    esc = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{esc}"'


def _lean_int(v: int) -> str:
    if not isinstance(v, int) or isinstance(v, bool):
        raise ValueError(f"Expected int, got {v!r}")
    return f"({v})" if v < 0 else str(v)


def _lean_nat(v: int) -> str:
    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
        raise ValueError(f"Expected nat (>=0), got {v!r}")
    return str(v)


def _lean_bool(v: bool) -> str:
    if not isinstance(v, bool):
        raise ValueError(f"Expected bool, got {v!r}")
    return "true" if v else "false"


def _lean_metrics(ms: list[dict[str, Any]]) -> str:
    items = [f"{{ key := {_lean_str(str(m['key']))}, value := {_lean_int(m['value'])} }}" for m in ms]
    return "[" + ", ".join(items) + "]"


def _lean_requirement(req: dict[str, Any]) -> str:
    t = req["type"]
    rid = _lean_str(str(req["reqId"]))
    mode = _lean_str(str(req["mode"]))
    if t == "runParity":
        return (
            f".runParity {rid} {mode} {_lean_str(req['runId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['target'])} {_lean_nat(req['tolPermille'])}"
        )
    if t == "runLowerBound":
        return (
            f".runLowerBound {rid} {mode} {_lean_str(req['runId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['minVal'])}"
        )
    if t == "runUpperBound":
        return (
            f".runUpperBound {rid} {mode} {_lean_str(req['runId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['maxVal'])}"
        )
    if t == "stepMassParity":
        return (
            f".stepMassParity {rid} {mode} {_lean_str(req['runId'])} "
            f"{_lean_nat(req['densityKgM3'])} {_lean_nat(req['tolPermille'])}"
        )
    if t == "crossSolver":
        return (
            f".crossSolver {rid} {mode} {_lean_str(req['runA'])} {_lean_str(req['runB'])} "
            f"{_lean_str(req['metric'])} {_lean_nat(req['tolPermille'])}"
        )
    if t == "gciConverged":
        return (
            f".gciConverged {rid} {mode} {_lean_str(req['studyId'])} "
            f"{_lean_nat(req['maxGciPermille'])} {_lean_bool(bool(req.get('allowMarginal', False)))}"
        )
    if t == "cadLowerBound":
        return f".cadLowerBound {rid} {mode} {_lean_str(req['metric'])} {_lean_int(req['minVal'])}"
    if t == "cadUpperBound":
        return f".cadUpperBound {rid} {mode} {_lean_str(req['metric'])} {_lean_int(req['maxVal'])}"
    if t == "artifactBound":
        return (
            f".artifactBound {rid} {mode} {_lean_str(req['artifactId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['minVal'])} {_lean_int(req['maxVal'])}"
        )
    raise ValueError(f"Unsupported requirement type: {t!r}")


def render_lean_defs(charter: dict[str, Any], pkg: dict[str, Any]) -> str:
    modes_lean = ", ".join(_lean_str(str(m)) for m in charter.get("requiredModes", []))
    allowed_det_lean = ", ".join(_lean_str(str(x)) for x in charter.get("allowedDetachedParts", []))
    reqs_lean = ",\n    ".join(_lean_requirement(r) for r in charter.get("requirements", []))

    cad = pkg["cad"]
    det_parts_lean = ", ".join(_lean_str(str(x)) for x in cad.get("detachedParts", []))

    run_lines = []
    for r in pkg.get("runs", []):
        run_lines.append(
            "    {\n"
            f"      runId := {_lean_str(r['runId'])},\n"
            f"      mode := {_lean_str(r['mode'])},\n"
            f"      solver := {_lean_str(r['solver'])},\n"
            f"      artifactSha256 := {_lean_str(r['artifactSha256'])},\n"
            f"      cadHash := {_lean_str(r['cadHash'])},\n"
            f"      runCompleted := {_lean_bool(r['runCompleted'])},\n"
            f"      solverErrors := {_lean_nat(r['solverErrors'])},\n"
            f"      metrics := {_lean_metrics(r.get('metrics', []))}\n"
            "    }"
        )

    gci_lines = []
    for g in pkg.get("gci", []):
        st = str(g["status"]).lower()
        if st not in VALID_GCI_STATUSES:
            raise ValueError(f"Invalid GCI status {st!r}")
        gci_lines.append(
            "    {\n"
            f"      studyId := {_lean_str(g['studyId'])},\n"
            f"      mode := {_lean_str(g['mode'])},\n"
            f"      cadHash := {_lean_str(g['cadHash'])},\n"
            f"      fineSha256 := {_lean_str(g['fineSha256'])},\n"
            f"      medSha256 := {_lean_str(g['medSha256'])},\n"
            f"      coarseSha256 := {_lean_str(g['coarseSha256'])},\n"
            f"      r21Milli := {_lean_nat(g['r21Milli'])},\n"
            f"      r32Milli := {_lean_nat(g['r32Milli'])},\n"
            f"      monotonic := {_lean_bool(g['monotonic'])},\n"
            f"      converging := {_lean_bool(g['converging'])},\n"
            f"      gciFinePermille := {_lean_nat(g['gciFinePermille'])},\n"
            f"      status := .{st}\n"
            "    }"
        )

    art_lines = []
    for a in pkg.get("artifacts", []):
        art_lines.append(
            "    {\n"
            f"      artifactId := {_lean_str(a['artifactId'])},\n"
            f"      mode := {_lean_str(a['mode'])},\n"
            f"      kind := {_lean_str(a['kind'])},\n"
            f"      artifactSha256 := {_lean_str(a['artifactSha256'])},\n"
            f"      cadHash := {_lean_str(a['cadHash'])},\n"
            f"      metrics := {_lean_metrics(a.get('metrics', []))}\n"
            "    }"
        )

    return f"""import EngCert.Spec

open EngCert

def charter : Charter := {{
  projectName := {_lean_str(charter['projectName'])},
  requiredModes := [{modes_lean}],
  allowedDetachedParts := [{allowed_det_lean}],
  requirements := [
    {reqs_lean}
  ]
}}

def evidence : EvidencePackage := {{
  cad := {{
    cadHash := {_lean_str(cad['cadHash'])},
    totalSolids := {_lean_nat(cad['totalSolids'])},
    invalidSolids := {_lean_nat(cad['invalidSolids'])},
    collisions := {_lean_nat(cad['collisions'])},
    detachedParts := [{det_parts_lean}],
    totalVolumeMm3 := {_lean_nat(cad['totalVolumeMm3'])},
    measurements := {_lean_metrics(cad.get('measurements', []))}
  }},
  runs := [
{",\n".join(run_lines)}
  ],
  gci := [
{",\n".join(gci_lines)}
  ],
  artifacts := [
{",\n".join(art_lines)}
  ]
}}
"""


def _ensure_spec_built(env: dict[str, str]) -> None:
    olean = ROOT / ".lake" / "build" / "lib" / "lean" / "EngCert" / "Spec.olean"
    spec_src = ROOT / "EngCert" / "Spec.lean"
    if not olean.is_file() or olean.stat().st_mtime < spec_src.stat().st_mtime:
        subprocess.run(["lake", "build", "EngCert.Spec"], cwd=ROOT, env=env, check=True, capture_output=True)


def _run_lean_file(lean_src: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".lean", encoding="utf-8", delete=False) as tf:
        tf.write(lean_src)
        tmp_path = Path(tf.name)
    try:
        return subprocess.run(
            ["lake", "env", "lean", str(tmp_path)],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        tmp_path.unlink(missing_ok=True)


def _parse_lean_diag_list(stdout: str) -> list[str]:
    return re.findall(r'"((?:[^"\\]|\\.)*)"', stdout)


_ALLOWED_STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def _audit_theorem_axioms(stdout: str, theorem_name: str) -> tuple[bool, list[str]]:
    """Verify theorem proved without sorryAx, ofReduceBool, or any non-standard axiom."""
    if "sorryAx" in stdout or "ofReduceBool" in stdout or "trustCompiler" in stdout:
        return False, ["FORBIDDEN_AXIOM"]
    no_ax_marker = f"'{theorem_name}' does not depend on any axioms"
    if no_ax_marker in stdout:
        return True, []
    dep_prefix = f"'{theorem_name}' depends on axioms:"
    for line in stdout.splitlines():
        if dep_prefix in line:
            ax_part = line.split(dep_prefix, 1)[1].strip().strip("[]")
            axioms = [a.strip() for a in ax_part.split(",") if a.strip()]
            if set(axioms).issubset(_ALLOWED_STANDARD_AXIOMS):
                return True, axioms
            return False, axioms
    return False, ["MISSING_AXIOM_REPORT"]


def verify_package(
    charter: dict[str, Any],
    pkg: dict[str, Any],
    *,
    out_cert: Path | None = None,
) -> dict[str, Any]:
    env = _env_with_elan()
    if shutil.which("lake", path=env.get("PATH")) is None:
        raise RuntimeError("Lean 4 `lake` binary not found on PATH or ~/.elan/bin")

    _ensure_spec_built(env)
    defs = render_lean_defs(charter, pkg)

    t0 = time.perf_counter()
    cert_src = (
        defs
        + "\ntheorem certificate : QualifiedPackage charter evidence := by\n  decide\n\n"
        + "#print axioms certificate\n"
    )
    res = _run_lean_file(cert_src, env)
    elapsed_s = time.perf_counter() - t0

    ax_ok, axioms = _audit_theorem_axioms(res.stdout, "certificate")
    no_sorry = "sorry" not in res.stderr.lower()

    if res.returncode == 0 and ax_ok and no_sorry:
        if out_cert is not None:
            out_cert.parent.mkdir(parents=True, exist_ok=True)
            out_cert.write_text(cert_src, encoding="utf-8")
        return {
            "status": "QUALIFIED",
            "verdict": "GO",
            "kernel_verified": True,
            "axioms": axioms,
            "lean_elapsed_s": round(elapsed_s, 3),
            "project": charter["projectName"],
            "revision": pkg.get("revision", "unknown"),
            "open_obligations": [],
            "cert_path": str(out_cert) if out_cert else None,
        }

    refute_src = (
        defs
        + "\ntheorem refuted : ¬ QualifiedPackage charter evidence := by\n  decide\n\n"
        + "#print axioms refuted\n"
        + "#eval diagnosePackage charter evidence\n"
    )
    t1 = time.perf_counter()
    res_ref = _run_lean_file(refute_src, env)
    elapsed_s += time.perf_counter() - t1

    ref_ax_ok, ref_axioms = _audit_theorem_axioms(res_ref.stdout, "refuted")
    refuted_ok = res_ref.returncode == 0 and ref_ax_ok
    eval_lines = [
        ln for ln in res_ref.stdout.splitlines()
        if "does not depend on any axioms" not in ln and "depends on axioms:" not in ln
    ]
    obligations = _parse_lean_diag_list("\n".join(eval_lines))
    if not obligations and res.stderr.strip():
        obligations = [res.stderr.strip()]

    return {
        "status": "WITHHELD",
        "verdict": "NO-GO",
        "kernel_verified": refuted_ok,
        "axioms": ref_axioms,
        "lean_elapsed_s": round(elapsed_s, 3),
        "project": charter["projectName"],
        "revision": pkg.get("revision", "unknown"),
        "open_obligations": obligations,
        "cert_path": None,
    }


def _resolve_path(raw_path: str, base_dir: Path) -> Path:
    p = Path(raw_path)
    return p if p.is_absolute() else (base_dir / p).resolve()


def _nested_get(obj: dict[str, Any], keys: list[str]) -> Any:
    cur: Any = obj
    for k in keys:
        cur = cur[k]
    return cur


def _extract_artifact_record(
    spec: dict[str, Any],
    *,
    default_cad_hash: str,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if spec.get("cadStepPath"):
        cad_hash = sha256_file(_resolve_path(spec["cadStepPath"], base_dir))
    elif spec.get("cadHashOverride") is not None:
        cad_hash = str(spec["cadHashOverride"])
    else:
        cad_hash = default_cad_hash

    metrics: dict[str, int] = {}
    art_path_str: str | None = None
    if spec.get("jsonPath"):
        apath = _resolve_path(spec["jsonPath"], base_dir)
        art_path_str = str(apath)
        art_sha = sha256_file(apath)
        payload = json.loads(apath.read_text(encoding="utf-8"))
        for metric_key, spec_val in spec.get("extractMetrics", {}).items():
            if isinstance(spec_val, dict):
                json_keys = list(spec_val["keys"])
                scale = float(spec_val.get("scale", 1.0))
                rmode = str(spec_val.get("round", "round"))
            else:
                json_keys = list(spec_val)
                scale = 1.0
                rmode = "round"
            raw_v = _nested_get(payload, json_keys)
            if isinstance(raw_v, bool):
                metrics[metric_key] = 1 if raw_v else 0
            elif isinstance(raw_v, str):
                raise ValueError(f"Artifact metric '{metric_key}' resolved to string {raw_v!r}; use extractMatches.")
            else:
                scaled = float(raw_v) * scale
                if rmode == "floor":
                    metrics[metric_key] = int(math.floor(scaled))
                elif rmode == "ceil":
                    metrics[metric_key] = int(math.ceil(scaled))
                else:
                    metrics[metric_key] = int(round(scaled))
        for metric_key, match_spec in spec.get("extractMatches", {}).items():
            raw_v = _nested_get(payload, list(match_spec["keys"]))
            metrics[metric_key] = 1 if raw_v == match_spec["equals"] else 0
        for metric_key, val in spec.get("extraMetrics", {}).items():
            metrics[metric_key] = int(val)
    else:
        art_sha = str(spec.get("artifactSha256", ""))
        for metric_key, val in spec.get("metrics", {}).items():
            metrics[metric_key] = int(val)

    rec = {
        "artifactId": str(spec["artifactId"]),
        "mode": str(spec["mode"]),
        "kind": str(spec.get("kind", "report")),
        "artifactSha256": art_sha,
        "cadHash": cad_hash,
        "metrics": [{"key": k, "value": v} for k, v in sorted(metrics.items())],
    }
    prov = {
        "artifactId": rec["artifactId"],
        "mode": rec["mode"],
        "path": art_path_str,
        "sha256": art_sha,
        "metrics": metrics,
    }
    return rec, prov


def audit_case(
    case_path: str | Path,
    *,
    out_cert: Path | None = None,
    out_evidence: Path | None = None,
    cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Run full artifact-first extraction (STEP + FEM + GCI + Artifacts) and Lean 4 kernel check."""
    t_start = time.perf_counter()
    cpath = Path(case_path).resolve()
    base_dir = cpath.parent
    case_cfg = json.loads(cpath.read_text(encoding="utf-8"))

    # Fail-closed guard: reject unconfirmed draft placeholders emitted by `eng-cert init`
    def _reject_unconfirmed(obj: Any, loc: str = "root") -> None:
        if isinstance(obj, str) and obj == "__CONFIRM_FROM_TZ__":
            raise ValueError(
                f"Unconfirmed placeholder '__CONFIRM_FROM_TZ__' at {loc}. "
                "Freeze real engineering targets from your TZ before running `eng-cert audit`."
            )
        if isinstance(obj, dict):
            for k, v in obj.items():
                if not str(k).startswith("_"):
                    _reject_unconfirmed(v, f"{loc}.{k}")
        elif isinstance(obj, list):
            for idx, v in enumerate(obj):
                _reject_unconfirmed(v, f"{loc}[{idx}]")

    _reject_unconfirmed(case_cfg)

    charter = {
        "projectName": str(case_cfg["charter"]["projectName"]),
        "requiredModes": list(case_cfg["charter"].get("requiredModes", [])),
        "allowedDetachedParts": [str(x) for x in case_cfg["charter"].get("allowedDetachedParts", [])],
        "requirements": list(case_cfg["charter"].get("requirements", [])),
    }

    geom_cfg = case_cfg["geometry"]
    step_report: dict[str, Any] | None = None
    if geom_cfg.get("stepPath"):
        if geom_cfg.get("measurements"):
            raise ValueError(
                "Hand-typed geometry.measurements is forbidden when stepPath is used; "
                "extract tolerance/DFM metrics from a hashed ArtifactRecord (jsonPath) instead."
            )
        step_file = _resolve_path(geom_cfg["stepPath"], base_dir)
        step_report = extract_step_evidence(
            step_file,
            vol_tol_mm3=float(geom_cfg.get("volTolMm3", 1e-3)),
            contact_tol_mm=float(geom_cfg.get("contactTolMm", 0.20)),
            allowed_pairs=geom_cfg.get("allowedCollisionPairs"),
            cache_dir=cache_dir,
        )
        cad_hash = step_report["sha256"]
        cad_evidence = {
            "cadHash": cad_hash,
            "totalSolids": int(step_report["total_solids"]),
            "invalidSolids": int(step_report["invalid_solids"]),
            "collisions": int(step_report["static_collisions"]),
            "detachedParts": [str(x) for x in step_report["detached_part_names"]],
            "totalVolumeMm3": int(round(float(step_report["total_volume_mm3"]))),
            "measurements": [
                {"key": str(k), "value": int(v)}
                for k, v in sorted(step_report.get("occt_metrics", {}).items())
            ],
        }
    elif "precomputedCad" in geom_cfg:
        raw_cad = dict(geom_cfg["precomputedCad"])
        cad_hash = str(raw_cad["cadHash"])
        cad_evidence = {
            "cadHash": cad_hash,
            "totalSolids": int(raw_cad["totalSolids"]),
            "invalidSolids": int(raw_cad["invalidSolids"]),
            "collisions": int(raw_cad["collisions"]),
            "detachedParts": [str(x) for x in raw_cad.get("detachedParts", [])],
            "totalVolumeMm3": int(raw_cad.get("totalVolumeMm3", 0)),
            "measurements": [
                {"key": str(k), "value": int(v)}
                for k, v in sorted(raw_cad.get("measurements", {}).items())
            ],
        }
    else:
        raise ValueError("Case geometry must specify 'stepPath' or 'precomputedCad'.")

    runs = []
    run_prov = []
    for run_spec in case_cfg.get("runs", []):
        rec, prov = extract_solver_run(run_spec, default_cad_hash=cad_hash, base_dir=base_dir)
        runs.append(rec)
        run_prov.append(prov)

    gcis = []
    gci_prov = []
    for gci_spec in case_cfg.get("gciStudies", []):
        rec, prov = extract_gci_study(gci_spec, default_cad_hash=cad_hash, base_dir=base_dir)
        gcis.append(rec)
        gci_prov.append(prov)

    artifacts = []
    art_prov = []
    for art_spec in case_cfg.get("artifacts", []):
        rec, prov = _extract_artifact_record(art_spec, default_cad_hash=cad_hash, base_dir=base_dir)
        artifacts.append(rec)
        art_prov.append(prov)

    evidence_pkg: dict[str, Any] = {
        "revision": str(case_cfg.get("revision", cpath.stem)),
        "cad": cad_evidence,
        "runs": runs,
        "gci": gcis,
        "artifacts": artifacts,
    }

    if out_evidence is not None:
        out_evidence.parent.mkdir(parents=True, exist_ok=True)
        out_evidence.write_text(
            json.dumps({"charter": charter, "evidence": evidence_pkg}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    report = verify_package(charter, evidence_pkg, out_cert=out_cert)
    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 3)
    report["case_path"] = str(cpath)
    report["extraction"] = {
        "step": step_report,
        "runs": run_prov,
        "gci": gci_prov,
        "artifacts": art_prov,
    }
    return report
