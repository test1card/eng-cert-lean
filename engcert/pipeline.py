#!/usr/bin/env python3
"""Hardened engineering & RKD audit pipeline (v4.1).

Closes all P0 & P1 pipeline TCB findings from independent GPT-6.3-Astra Red-Team audit:
  - Strict JSON parsing: rejects duplicate keys, NaN/Inf, string booleans ("false"), and unknown top-level keys.
  - Charter owns ALL tolerances & extraction policies: `geometryPolicy` (`volTolMm3`, `contactTolMm`),
    `artifactPolicies` (`extractMetrics`), and `runAuditPolicies` (`singleLayerAuditKey`).
    `manifest.json` contains ONLY typed file paths and is forbidden from setting tolerances/scales.
  - Optional `--expected-charter-sha256` lock for trusted CI enforcement.
  - Unlinks stale `out_cert` whenever verdict is not `PROVED` (prevents stale green Cert.lean reuse).
  - External subprocess timeout on Lean 4 (`INDETERMINATE` vs `PROVED` vs `REFUTED`).
  - `verify_package` accepts both raw `evidence.json` and `--out-evidence` bundle envelopes.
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

from engcert.fem_extractor import UNIT_SCALES, extract_gci_study, extract_solver_run
from engcert.rkd_extractor import extract_rkd_package
from engcert.step_extractor import extract_step_evidence, sha256_file

ROOT = Path(__file__).resolve().parent.parent
VALID_GCI_STATUSES = {"pass", "marginal", "warn", "inconclusive", "reject"}
VALID_CHECK_STATUSES = {"pass", "warn", "fail", "inconclusive", "usageError"}
VALID_CAD_STATUSES = {"modeled", "consumable", "reference"}
VALID_MODE_KINDS = {"physics", "rkd", "artifact"}
_ALLOWED_STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
_CHARTER_ALLOWED_KEYS = {
    "projectName",
    "geometryPolicy",
    "requiredModes",
    "allowedDetachedParts",
    "allowedCollisions",
    "artifactPolicies",
    "runAuditPolicies",
    "requirements",
}
_MANIFEST_ALLOWED_KEYS = {
    "revision",
    "geometry",
    "runs",
    "gciStudies",
    "rkdPackages",
    "artifacts",
    "externalChecks",
}


def load_strict_json(path: Path) -> Any:
    """Parse JSON fail-closed: reject duplicate keys and NaN/Infinity constants."""
    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key {k!r} in {path}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-finite JSON constant {tok!r} forbidden in {path}")

    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_dup_pairs,
        parse_constant=_reject_const,
    )


def _strict_bool(v: Any, field: str) -> bool:
    if not isinstance(v, bool):
        raise ValueError(f"Expected strict JSON boolean for {field}, got {v!r}")
    return v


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
        raise ValueError(f"Expected strict bool, got {v!r}")
    return "true" if v else "false"


def _lean_unit_system(u: str) -> str:
    if u not in UNIT_SCALES:
        raise ValueError(f"Invalid UnitSystem {u!r}")
    return f".{u}"


def _lean_mode_spec(m: Any) -> str:
    if not isinstance(m, dict) or "name" not in m or "kind" not in m:
        raise ValueError(f"requiredModes entry must be {{'name': str, 'kind': 'physics'|'rkd'|'artifact'}}, got {m!r}")
    kind = str(m["kind"])
    if kind not in VALID_MODE_KINDS:
        raise ValueError(f"Invalid ModeKind {kind!r}; expected one of {sorted(VALID_MODE_KINDS)}")
    return f"{{ name := {_lean_str(str(m['name']))}, kind := .{kind} }}"


def _lean_metrics(ms: list[dict[str, Any]]) -> str:
    items = [f"{{ key := {_lean_str(str(m['key']))}, value := {_lean_int(m['value'])} }}" for m in ms]
    return "[" + ", ".join(items) + "]"


def _lean_part_materials(parts: list[dict[str, Any]]) -> str:
    items = [
        f"{{ partName := {_lean_str(p['partName'])}, densityKgM3 := {_lean_nat(p['densityKgM3'])} }}"
        for p in parts
    ]
    return "[" + ", ".join(items) + "]"


def _lean_rkd_charter(rc: dict[str, Any]) -> str:
    stds = ", ".join(_lean_str(str(s)) for s in rc.get("allowedStandards", []))
    req_mat = _strict_bool(rc.get("requireMaterialOnDraws", True), "rkdCharter.requireMaterialOnDraws")
    req_e4 = _strict_bool(rc.get("requireE4Schematic", False), "rkdCharter.requireE4Schematic")
    req_std = _strict_bool(rc.get("requireStandardsChecked", False), "rkdCharter.requireStandardsChecked")
    return (
        "{ "
        f"massRollupTolPermille := {_lean_nat(rc.get('massRollupTolPermille', 5))}, "
        f"requireMaterialOnDraws := {_lean_bool(req_mat)}, "
        f"requireE4Schematic := {_lean_bool(req_e4)}, "
        f"requireStandardsChecked := {_lean_bool(req_std)}, "
        f"allowedStandards := [{stds}] "
        "}"
    )


def _lean_requirement(req: dict[str, Any]) -> str:
    t = req["type"]
    rid = _lean_str(str(req["reqId"]))
    if t == "runParity":
        return (
            f".runParity {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['target'])} {_lean_nat(req.get('absTol', 0))} {_lean_nat(req.get('relTolPermille', 0))}"
        )
    if t == "runLowerBound":
        return (
            f".runLowerBound {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['minVal'])}"
        )
    if t == "runUpperBound":
        return (
            f".runUpperBound {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['maxVal'])}"
        )
    if t == "runUnitSystem":
        return (
            f".runUnitSystem {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} "
            f"{_lean_unit_system(req['expectedUnits'])}"
        )
    if t == "submodelMassParity":
        return (
            f".submodelMassParity {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} "
            f"{_lean_part_materials(req['parts'])} {_lean_nat(req['tolPermille'])}"
        )
    if t == "crossSolver":
        return (
            f".crossSolver {rid} {_lean_str(req['mode'])} {_lean_str(req['runA'])} {_lean_str(req['runB'])} "
            f"{_lean_str(req['metric'])} {_lean_nat(req.get('absTol', 0))} {_lean_nat(req.get('relTolPermille', 0))}"
        )
    if t == "gciConverged":
        am = _strict_bool(req.get("allowMarginal", False), f"requirements[{req['reqId']}].allowMarginal")
        return (
            f".gciConverged {rid} {_lean_str(req['mode'])} {_lean_str(req['studyId'])} "
            f"{_lean_str(req['targetRunId'])} {_lean_str(req['qoiKey'])} "
            f"{_lean_nat(req['formalOrderMilli'])} {_lean_nat(req['maxGciPermille'])} "
            f"{_lean_bool(am)}"
        )
    if t == "cadLowerBound":
        return f".cadLowerBound {rid} {_lean_str(req['metric'])} {_lean_int(req['minVal'])}"
    if t == "cadUpperBound":
        return f".cadUpperBound {rid} {_lean_str(req['metric'])} {_lean_int(req['maxVal'])}"
    if t == "rkdPackage":
        return f".rkdPackage {rid} {_lean_str(req['mode'])} {_lean_str(req['packageId'])} {_lean_rkd_charter(req['rkdCharter'])}"
    if t == "artifactBound":
        return (
            f".artifactBound {rid} {_lean_str(req['mode'])} {_lean_str(req['artifactId'])} {_lean_str(req['metric'])} "
            f"{_lean_int(req['minVal'])} {_lean_int(req['maxVal'])}"
        )
    if t == "externalCheckPassed":
        aw = _strict_bool(req.get("allowWarn", False), f"requirements[{req['reqId']}].allowWarn")
        return (
            f".externalCheckPassed {rid} {_lean_str(req['mode'])} {_lean_str(req['checkId'])} "
            f"{_lean_str(req['expectedOwner'])} {_lean_str(req['expectedScope'])} {_lean_bool(aw)}"
        )
    raise ValueError(f"Unsupported requirement type: {t!r}")


def _lean_rkd_pkg(r: dict[str, Any]) -> str:
    srcs = ", ".join(
        f"{{ artifactKey := {_lean_str(s['artifactKey'])}, expectedSha256 := {_lean_str(s['expectedSha256'])}, actualSha256 := {_lean_str(s['actualSha256'])} }}"
        for s in r.get("sourceDigests", [])
    )
    cads = ", ".join(
        f"{{ partNumber := {_lean_str(c['partNumber'])}, qty := {_lean_nat(c['qty'])}, massEachMg := {_lean_nat(c['massEachMg'])}, material := {_lean_str(c['material'])} }}"
        for c in r.get("cadParts", [])
    )
    boms = []
    for b in r.get("bomItems", []):
        st = str(b["cadStatus"])
        if st not in VALID_CAD_STATUSES:
            raise ValueError(f"Invalid cadStatus {st!r}")
        boms.append(
            f"{{ partNumber := {_lean_str(b['partNumber'])}, balloon := {_lean_str(b['balloon'])}, qty := {_lean_nat(b['qty'])}, massEachMg := {_lean_nat(b['massEachMg'])}, material := {_lean_str(b['material'])}, cadStatus := .{st} }}"
        )
    calls = ", ".join(
        f"{{ balloon := {_lean_str(c['balloon'])}, partNumber := {_lean_str(c['partNumber'])}, qty := {_lean_nat(c['qty'])}, material := {_lean_str(c['material'])} }}"
        for c in r.get("drawingCallouts", [])
    )
    schs = ", ".join(
        f"{{ designator := {_lean_str(d['designator'])}, partNumber := {_lean_str(d['partNumber'])} }}"
        for d in r.get("schematicDesigs", [])
    )
    bdes = ", ".join(
        f"{{ designator := {_lean_str(d['designator'])}, partNumber := {_lean_str(d['partNumber'])} }}"
        for d in r.get("bomDesigs", [])
    )
    stds = ", ".join(_lean_str(str(s)) for s in r.get("citedStandards", []))
    return (
        "    {\n"
        f"      packageId := {_lean_str(r['packageId'])},\n"
        f"      packageSha256 := {_lean_str(r['packageSha256'])},\n"
        f"      embeddedCadStepSha := {_lean_str(r['embeddedCadStepSha'])},\n"
        f"      declaredTotalMassMg := {_lean_nat(r['declaredTotalMassMg'])},\n"
        f"      sourceDigests := [{srcs}],\n"
        f"      cadParts := [{cads}],\n"
        f"      bomItems := [{', '.join(boms)}],\n"
        f"      drawingCallouts := [{calls}],\n"
        f"      schematicDesigs := [{schs}],\n"
        f"      bomDesigs := [{bdes}],\n"
        f"      citedStandards := [{stds}]\n"
        "    }"
    )


def _geom_policy_ints(charter: dict[str, Any]) -> tuple[int, int]:
    gp = charter.get("geometryPolicy") or {}
    vol_mm3 = float(gp.get("volTolMm3", 0.001))
    contact_mm = float(gp.get("contactTolMm", 0.20))
    return int(round(vol_mm3 * 1000.0)), int(round(contact_mm * 1000.0))


def render_lean_defs(charter: dict[str, Any], pkg: dict[str, Any], *, charter_sha256: str = "") -> str:
    max_vol_milli, max_contact_um = _geom_policy_ints(charter)
    modes_lean = ", ".join(_lean_mode_spec(m) for m in charter.get("requiredModes", []))
    allowed_det_lean = ", ".join(_lean_str(str(x)) for x in charter.get("allowedDetachedParts", []))
    allowed_col_lean = ", ".join(
        f"{{ partA := {_lean_str(a['partA'])}, partB := {_lean_str(a['partB'])}, maxVolumeMilliMm3 := {_lean_nat(a['maxVolumeMilliMm3'])} }}"
        for a in charter.get("allowedCollisions", [])
    )
    reqs_lean = ",\n    ".join(_lean_requirement(r) for r in charter.get("requirements", []))

    cad = pkg["cad"]
    det_parts_lean = ", ".join(_lean_str(str(x)) for x in cad.get("detachedParts", []))
    col_lean = ", ".join(
        f"{{ partA := {_lean_str(c['partA'])}, partB := {_lean_str(c['partB'])}, volumeMilliMm3 := {_lean_nat(c['volumeMilliMm3'])} }}"
        for c in cad.get("collisions", [])
    )

    run_lines = [
        "    {\n"
        f"      runId := {_lean_str(r['runId'])},\n"
        f"      mode := {_lean_str(r['mode'])},\n"
        f"      solver := {_lean_str(r['solver'])},\n"
        f"      unitSystem := {_lean_unit_system(r['unitSystem'])},\n"
        f"      bundleSha256 := {_lean_str(r['bundleSha256'])},\n"
        f"      cadHash := {_lean_str(r['cadHash'])},\n"
        f"      runCompleted := {_lean_bool(_strict_bool(r['runCompleted'], 'runCompleted'))},\n"
        f"      solverErrors := {_lean_nat(r['solverErrors'])},\n"
        f"      metrics := {_lean_metrics(r.get('metrics', []))}\n"
        "    }"
        for r in pkg.get("runs", [])
    ]

    gci_lines = []
    for g in pkg.get("gci", []):
        st = str(g["status"]).lower()
        if st not in VALID_GCI_STATUSES:
            raise ValueError(f"Invalid GCI status {st!r}")
        gci_lines.append(
            "    {\n"
            f"      studyId := {_lean_str(g['studyId'])},\n"
            f"      mode := {_lean_str(g['mode'])},\n"
            f"      qoiKey := {_lean_str(g['qoiKey'])},\n"
            f"      unitSystem := {_lean_unit_system(g['unitSystem'])},\n"
            f"      cadHash := {_lean_str(g['cadHash'])},\n"
            f"      medCadHash := {_lean_str(g['medCadHash'])},\n"
            f"      coarseCadHash := {_lean_str(g['coarseCadHash'])},\n"
            f"      fineBundleSha256 := {_lean_str(g['fineBundleSha256'])},\n"
            f"      medBundleSha256 := {_lean_str(g['medBundleSha256'])},\n"
            f"      coarseBundleSha256 := {_lean_str(g['coarseBundleSha256'])},\n"
            f"      medCompleted := {_lean_bool(_strict_bool(g['medCompleted'], 'medCompleted'))},\n"
            f"      medErrors := {_lean_nat(g['medErrors'])},\n"
            f"      coarseCompleted := {_lean_bool(_strict_bool(g['coarseCompleted'], 'coarseCompleted'))},\n"
            f"      coarseErrors := {_lean_nat(g['coarseErrors'])},\n"
            f"      h1Um := {_lean_nat(g['h1Um'])},\n"
            f"      h2Um := {_lean_nat(g['h2Um'])},\n"
            f"      h3Um := {_lean_nat(g['h3Um'])},\n"
            f"      f1Scaled := {_lean_int(g['f1Scaled'])},\n"
            f"      f2Scaled := {_lean_int(g['f2Scaled'])},\n"
            f"      f3Scaled := {_lean_int(g['f3Scaled'])},\n"
            f"      gciFinePermille := {_lean_nat(g['gciFinePermille'])},\n"
            f"      formalOrderMilli := {_lean_nat(g['formalOrderMilli'])},\n"
            f"      status := .{st}\n"
            "    }"
        )

    rkd_lines = [_lean_rkd_pkg(r) for r in pkg.get("rkdPackages", [])]

    art_lines = [
        "    {\n"
        f"      artifactId := {_lean_str(a['artifactId'])},\n"
        f"      mode := {_lean_str(a['mode'])},\n"
        f"      kind := {_lean_str(a['kind'])},\n"
        f"      artifactSha256 := {_lean_str(a['artifactSha256'])},\n"
        f"      cadHash := {_lean_str(a['cadHash'])},\n"
        f"      metrics := {_lean_metrics(a.get('metrics', []))}\n"
        "    }"
        for a in pkg.get("artifacts", [])
    ]

    ext_lines = []
    for ec in pkg.get("externalChecks", []):
        st = str(ec["status"])
        if st not in VALID_CHECK_STATUSES:
            raise ValueError(f"Invalid external check status {st!r}")
        ext_lines.append(
            "    {\n"
            f"      checkId := {_lean_str(ec['checkId'])},\n"
            f"      ownerTool := {_lean_str(ec['ownerTool'])},\n"
            f"      toolVersion := {_lean_str(ec['toolVersion'])},\n"
            f"      scope := {_lean_str(ec['scope'])},\n"
            f"      inputSha256 := {_lean_str(ec['inputSha256'])},\n"
            f"      reportSha256 := {_lean_str(ec['reportSha256'])},\n"
            f"      cadHash := {_lean_str(ec['cadHash'])},\n"
            f"      status := .{st}\n"
            "    }"
        )

    # P1-7 Python 3.11 compatibility: pre-join newline lists outside f-string expressions!
    runs_body = ",\n".join(run_lines)
    gci_body = ",\n".join(gci_lines)
    rkd_body = ",\n".join(rkd_lines)
    arts_body = ",\n".join(art_lines)
    exts_body = ",\n".join(ext_lines)
    header_comment = f"/- Frozen Charter SHA-256: {charter_sha256} -/\n" if charter_sha256 else ""
    return f"""{header_comment}import EngCert

open EngCert EngCert.Core

set_option maxRecDepth 8192
set_option maxHeartbeats 400000

def charter : Charter := {{
  projectName := {_lean_str(charter['projectName'])},
  maxVolTolMilliMm3 := {_lean_nat(max_vol_milli)},
  maxContactTolUm := {_lean_nat(max_contact_um)},
  requiredModes := [{modes_lean}],
  allowedDetachedParts := [{allowed_det_lean}],
  allowedCollisions := [{allowed_col_lean}],
  requirements := [
    {reqs_lean}
  ]
}}

def evidence : EvidencePackage := {{
  cad := {{
    cadHash := {_lean_str(cad['cadHash'])},
    volTolMilliMm3 := {_lean_nat(cad['volTolMilliMm3'])},
    contactTolUm := {_lean_nat(cad['contactTolUm'])},
    totalSolids := {_lean_nat(cad['totalSolids'])},
    invalidSolids := {_lean_nat(cad['invalidSolids'])},
    booleanErrors := {_lean_nat(cad['booleanErrors'])},
    reportedCollisionCount := {_lean_nat(cad['reportedCollisionCount'])},
    collisions := [{col_lean}],
    detachedParts := [{det_parts_lean}],
    totalVolumeMm3 := {_lean_nat(cad['totalVolumeMm3'])},
    measurements := {_lean_metrics(cad.get('measurements', []))}
  }},
  runs := [
{runs_body}
  ],
  gci := [
{gci_body}
  ],
  rkdPackages := [
{rkd_body}
  ],
  artifacts := [
{arts_body}
  ],
  externalChecks := [
{exts_body}
  ]
}}
"""


def _ensure_spec_built(env: dict[str, str]) -> None:
    olean = ROOT / ".lake" / "build" / "lib" / "lean" / "EngCert" / "Spec.olean"
    spec_files = [
        ROOT / "EngCert" / "Core" / "Units.lean",
        ROOT / "EngCert" / "Core" / "Physics.lean",
        ROOT / "EngCert" / "Core" / "RkdSsot.lean",
        ROOT / "EngCert" / "Spec.lean",
    ]
    newest = max(p.stat().st_mtime for p in spec_files if p.is_file())
    if not olean.is_file() or olean.stat().st_mtime < newest:
        subprocess.run(["lake", "build"], cwd=ROOT, env=env, check=True, capture_output=True)


def _run_lean_file(lean_src: str, env: dict[str, str], *, timeout_s: int = 120) -> subprocess.CompletedProcess[str] | None:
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
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    finally:
        tmp_path.unlink(missing_ok=True)


def _parse_lean_diag_list(stdout: str) -> list[str]:
    return re.findall(r'"((?:[^"\\]|\\.)*)"', stdout)


def _audit_theorem_axioms(stdout: str, theorem_name: str) -> tuple[bool, list[str]]:
    if "sorryAx" in stdout or "ofReduceBool" in stdout or "trustCompiler" in stdout:
        return False, ["FORBIDDEN_AXIOM"]
    if f"'{theorem_name}' does not depend on any axioms" in stdout:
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
    charter_sha256: str = "",
    lean_timeout_s: int = 120,
) -> dict[str, Any]:
    env = _env_with_elan()
    if shutil.which("lake", path=env.get("PATH")) is None:
        raise RuntimeError("Lean 4 `lake` binary not found on PATH or ~/.elan/bin")

    _ensure_spec_built(env)
    defs = render_lean_defs(charter, pkg, charter_sha256=charter_sha256)

    t0 = time.perf_counter()
    cert_src = (
        defs
        + "\ntheorem certificate : QualifiedPackage charter evidence := by\n  decide\n\n"
        + "#print axioms certificate\n"
    )
    res = _run_lean_file(cert_src, env, timeout_s=lean_timeout_s)
    elapsed_s = time.perf_counter() - t0

    if res is None:
        if out_cert is not None:
            out_cert.unlink(missing_ok=True)
        return {
            "status": "INDETERMINATE",
            "outcome": "INDETERMINATE",
            "verdict": "NO-GO",
            "kernel_verified": False,
            "axioms": [],
            "charter_sha256": charter_sha256 or None,
            "lean_elapsed_s": round(elapsed_s, 3),
            "project": charter["projectName"],
            "revision": pkg.get("revision", "unknown"),
            "open_obligations": [f"[LEAN/TIMEOUT] Lean 4 verification exceeded {lean_timeout_s}s timeout."],
            "cert_path": None,
        }

    ax_ok, axioms = _audit_theorem_axioms(res.stdout, "certificate")
    no_sorry = "sorry" not in res.stderr.lower()

    if res.returncode == 0 and ax_ok and no_sorry:
        if out_cert is not None:
            # P1-7 atomic certificate publication via temp file + os.replace
            out_cert.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", suffix=".lean.tmp", dir=out_cert.parent, encoding="utf-8", delete=False
            ) as tf:
                tf.write(cert_src)
                tmp_cert = Path(tf.name)
            os.replace(tmp_cert, out_cert)
        return {
            "status": "QUALIFIED",
            "outcome": "PROVED",
            "verdict": "GO",
            "kernel_verified": True,
            "axioms": axioms,
            "charter_sha256": charter_sha256 or None,
            "lean_elapsed_s": round(elapsed_s, 3),
            "project": charter["projectName"],
            "revision": pkg.get("revision", "unknown"),
            "open_obligations": [],
            "cert_path": str(out_cert) if out_cert else None,
        }

    # P1 fix: remove any stale green Cert.lean from a previous run!
    if out_cert is not None:
        out_cert.unlink(missing_ok=True)

    refute_src = (
        defs
        + "\ntheorem refuted : ¬ QualifiedPackage charter evidence := by\n  decide\n\n"
        + "#print axioms refuted\n"
        + "#eval diagnosePackage charter evidence\n"
    )
    t1 = time.perf_counter()
    res_ref = _run_lean_file(refute_src, env, timeout_s=lean_timeout_s)
    elapsed_s += time.perf_counter() - t1

    if res_ref is None:
        return {
            "status": "INDETERMINATE",
            "outcome": "INDETERMINATE",
            "verdict": "NO-GO",
            "kernel_verified": False,
            "axioms": [],
            "charter_sha256": charter_sha256 or None,
            "lean_elapsed_s": round(elapsed_s, 3),
            "project": charter["projectName"],
            "revision": pkg.get("revision", "unknown"),
            "open_obligations": [f"[LEAN/TIMEOUT] Lean 4 refutation exceeded {lean_timeout_s}s timeout."],
            "cert_path": None,
        }

    ref_ax_ok, ref_axioms = _audit_theorem_axioms(res_ref.stdout, "refuted")
    eval_lines = [
        ln for ln in res_ref.stdout.splitlines()
        if "does not depend on any axioms" not in ln and "depends on axioms:" not in ln
    ]
    obligations = _parse_lean_diag_list("\n".join(eval_lines))
    if not obligations and res.stderr.strip():
        obligations = [res.stderr.strip()]

    kernel_refuted = bool(res_ref.returncode == 0 and ref_ax_ok)
    return {
        "status": "WITHHELD" if kernel_refuted else "INDETERMINATE",
        "outcome": "REFUTED" if kernel_refuted else "INDETERMINATE",
        "verdict": "NO-GO",
        "kernel_verified": kernel_refuted,
        "axioms": ref_axioms,
        "charter_sha256": charter_sha256 or None,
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


def _extract_artifact_record(
    spec: dict[str, Any],
    *,
    base_dir: Path,
    charter_extract_metrics: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    # P0-1 fix: forbid extractMetrics/scale/round overrides in manifest.json — they MUST come from frozen Charter!
    for forbidden in ("extraMetrics", "metrics", "cadHashOverride", "extractMetrics", "extractMatches"):
        if forbidden in spec:
            raise ValueError(
                f"Forbidden unverified field '{forbidden}' in manifest artifact '{spec.get('artifactId')}'. "
                "Extraction rules (`extractMetrics`) MUST be frozen in Charter `artifactPolicies[artifactId]`."
            )
    if not spec.get("jsonPath"):
        raise ValueError(f"Artifact '{spec.get('artifactId')}' MUST specify a real `jsonPath` on disk.")

    apath = _resolve_path(spec["jsonPath"], base_dir)
    if not apath.is_file():
        raise FileNotFoundError(f"Artifact JSON not found: {apath}")
    art_sha = sha256_file(apath)
    payload = load_strict_json(apath)

    cad_hash = ""
    if spec.get("cadStepShaKeys"):
        try:
            cad_hash = str(_nested_get(payload, list(spec["cadStepShaKeys"])))
        except (KeyError, IndexError, TypeError):
            cad_hash = ""
    elif spec.get("provenanceManifestPath"):
        ppath = _resolve_path(spec["provenanceManifestPath"], base_dir)
        if ppath.is_file():
            pm = load_strict_json(ppath)
            if str(pm.get("artifact_sha256", "")) == art_sha:
                cad_hash = str(pm.get("step_sha256", ""))

    metrics: dict[str, int] = {}
    for metric_key, spec_val in (charter_extract_metrics or {}).items():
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
            raise ValueError(f"Artifact metric '{metric_key}' is string {raw_v!r}; use numeric raw fields.")
        else:
            scaled = float(raw_v) * scale
            if not math.isfinite(scaled):
                raise ValueError(f"Non-finite artifact metric '{metric_key}': {scaled!r}")
            if rmode == "floor":
                metrics[metric_key] = int(math.floor(scaled))
            elif rmode == "ceil":
                metrics[metric_key] = int(math.ceil(scaled))
            else:
                metrics[metric_key] = int(round(scaled))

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
        "path": str(apath),
        "sha256": art_sha,
        "cadHash": cad_hash,
        "metrics": metrics,
    }
    return rec, prov


def _map_external_status(raw: Any) -> str:
    s = str(raw or "").strip().upper()
    if s == "PASS":
        return "pass"
    if s == "WARN":
        return "warn"
    if s == "FAIL":
        return "fail"
    if s == "INCONCLUSIVE":
        return "inconclusive"
    return "usageError"


def _extract_external_check_record(
    spec: dict[str, Any],
    *,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """P0-A: Extract a mandatory external MechDfX / FEMis check report with live SHA-256 verification."""
    rpath = _resolve_path(spec["reportJsonPath"], base_dir)
    if not rpath.is_file():
        raise FileNotFoundError(f"External check report JSON not found: {rpath}")
    rep_sha = sha256_file(rpath)
    payload = load_strict_json(rpath)

    ipath = _resolve_path(spec["inputPath"], base_dir)
    if not ipath.is_file():
        raise FileNotFoundError(f"External check input file not found: {ipath}")
    in_sha = sha256_file(ipath)

    cad_hash = ""
    if spec.get("provenanceManifestPath"):
        ppath = _resolve_path(spec["provenanceManifestPath"], base_dir)
        if ppath.is_file():
            pm = load_strict_json(ppath)
            if str(pm.get("report_sha256", "")) == rep_sha and str(pm.get("input_sha256", "")) == in_sha:
                cad_hash = str(pm.get("step_sha256", ""))

    raw_status = payload.get("status") or payload.get("overall") or payload.get("verdict")
    status = _map_external_status(raw_status)
    rec = {
        "checkId": str(spec["checkId"]),
        "ownerTool": str(spec["ownerTool"]),
        "toolVersion": str(spec["toolVersion"]),
        "scope": str(spec["scope"]),
        "inputSha256": in_sha,
        "reportSha256": rep_sha,
        "cadHash": cad_hash,
        "status": status,
    }
    prov = {**rec, "reportPath": str(rpath), "inputPath": str(ipath)}
    return rec, prov


def audit_project(
    charter_path: str | Path,
    manifest_path: str | Path,
    *,
    out_cert: Path | None = None,
    out_evidence: Path | None = None,
    cache_dir: Path | None = None,
    expected_charter_sha256: str | None = None,
    lean_timeout_s: int = 120,
) -> dict[str, Any]:
    """Run hardened v4.1 audit over physically separated frozen `charter.json` and `manifest.json`."""
    t_start = time.perf_counter()
    cpath = Path(charter_path).resolve()
    mpath = Path(manifest_path).resolve()
    if not cpath.is_file():
        raise FileNotFoundError(f"Charter file not found: {cpath}")
    if not mpath.is_file():
        raise FileNotFoundError(f"Manifest file not found: {mpath}")

    charter_sha = sha256_file(cpath)
    if expected_charter_sha256 and charter_sha.lower() != expected_charter_sha256.strip().lower():
        raise ValueError(
            f"Charter SHA-256 mismatch! Expected {expected_charter_sha256}, got {charter_sha} ({cpath})."
        )

    raw_charter = load_strict_json(cpath)
    raw_manifest = load_strict_json(mpath)
    if not isinstance(raw_charter, dict) or not isinstance(raw_manifest, dict):
        raise ValueError("Charter and manifest must be JSON objects.")

    unknown_ch = sorted(k for k in raw_charter if k not in _CHARTER_ALLOWED_KEYS and not k.startswith("_"))
    if unknown_ch:
        raise ValueError(f"Unknown top-level keys in charter {cpath}: {unknown_ch}")
    unknown_mf = sorted(k for k in raw_manifest if k not in _MANIFEST_ALLOWED_KEYS and not k.startswith("_"))
    if unknown_mf:
        raise ValueError(f"Unknown top-level keys in manifest {mpath}: {unknown_mf}")

    _reject_unconfirmed(raw_charter, "charter")
    _reject_unconfirmed(raw_manifest, "manifest")

    geom_policy = raw_charter.get("geometryPolicy") or {"volTolMm3": 0.001, "contactTolMm": 0.20}
    vol_tol_mm3 = float(geom_policy.get("volTolMm3", 0.001))
    contact_tol_mm = float(geom_policy.get("contactTolMm", 0.20))

    charter = {
        "projectName": str(raw_charter["projectName"]),
        "geometryPolicy": {"volTolMm3": vol_tol_mm3, "contactTolMm": contact_tol_mm},
        "requiredModes": list(raw_charter.get("requiredModes", [])),
        "allowedDetachedParts": [str(x) for x in raw_charter.get("allowedDetachedParts", [])],
        "allowedCollisions": list(raw_charter.get("allowedCollisions", [])),
        "artifactPolicies": dict(raw_charter.get("artifactPolicies") or {}),
        "runAuditPolicies": dict(raw_charter.get("runAuditPolicies") or {}),
        "requirements": list(raw_charter.get("requirements", [])),
    }

    base_dir = mpath.parent
    geom_cfg = raw_manifest["geometry"]
    # P0-1 & P0-4 fix: manifest.geometry CANNOT override tolerances or inject precomputed/measurements!
    for forbidden in ("precomputedCad", "allowedCollisionPairs", "measurements", "volTolMm3", "contactTolMm"):
        if forbidden in geom_cfg and geom_cfg[forbidden] is not None:
            raise ValueError(
                f"Forbidden geometry field '{forbidden}' in manifest {mpath}. "
                "Geometry tolerances (`geometryPolicy`) and collision exceptions belong strictly in frozen Charter."
            )
    if not geom_cfg.get("stepPath"):
        raise ValueError(f"Manifest {mpath} MUST provide a real `geometry.stepPath`.")

    step_file = _resolve_path(geom_cfg["stepPath"], base_dir)
    step_report = extract_step_evidence(
        step_file,
        vol_tol_mm3=vol_tol_mm3,
        contact_tol_mm=contact_tol_mm,
        cache_dir=cache_dir,
    )

    cad_metrics_map: dict[str, int] = {
        str(k): int(v) for k, v in step_report.get("occt_metrics", {}).items()
    }
    part_vols = step_report.get("part_volumes_mm3", {})
    for req in charter["requirements"]:
        if req.get("type") == "submodelMassParity":
            for pm in req.get("parts", []):
                pname = str(pm["partName"])
                if pname != "*" and pname in part_vols:
                    cad_metrics_map[f"part_vol_mm3:{pname}"] = int(round(float(part_vols[pname])))

    raw_collisions = step_report.get("collisions", [])
    cad_evidence = {
        "cadHash": step_report["sha256"],
        "volTolMilliMm3": int(round(vol_tol_mm3 * 1000.0)),
        "contactTolUm": int(round(contact_tol_mm * 1000.0)),
        "totalSolids": int(step_report["total_solids"]),
        "invalidSolids": int(step_report["invalid_solids"]),
        "booleanErrors": int(step_report.get("boolean_errors", 0)),
        "reportedCollisionCount": int(step_report["static_collisions"]),
        "collisions": [
            {
                "partA": str(col["part_i"]),
                "partB": str(col["part_j"]),
                "volumeMilliMm3": int(col["volume_milli_mm3"]),
            }
            for col in raw_collisions
        ],
        "detachedParts": [str(x) for x in step_report["detached_part_names"]],
        "totalVolumeMm3": int(round(float(step_report["total_volume_mm3"]))),
        "measurements": [
            {"key": str(k), "value": int(v)}
            for k, v in sorted(cad_metrics_map.items())
        ],
    }

    runs, run_prov = [], []
    run_policies = charter["runAuditPolicies"]
    for run_spec in raw_manifest.get("runs", []):
        rid = str(run_spec["runId"])
        sl_key = (run_policies.get(rid) or {}).get("singleLayerAuditKey")
        rec, prov = extract_solver_run(run_spec, base_dir=base_dir, charter_single_layer_key=sl_key)
        runs.append(rec)
        run_prov.append(prov)

    gcis, gci_prov = [], []
    for gci_spec in raw_manifest.get("gciStudies", []):
        rec, prov = extract_gci_study(gci_spec, base_dir=base_dir)
        gcis.append(rec)
        gci_prov.append(prov)

    rkd_pkgs, rkd_prov = [], []
    for rkd_spec in raw_manifest.get("rkdPackages", []):
        rec, prov = extract_rkd_package(rkd_spec, base_dir=base_dir)
        rkd_pkgs.append(rec)
        rkd_prov.append(prov)

    artifacts, art_prov = [], []
    art_policies = charter["artifactPolicies"]
    for art_spec in raw_manifest.get("artifacts", []):
        aid = str(art_spec["artifactId"])
        pol_metrics = (art_policies.get(aid) or {}).get("extractMetrics")
        rec, prov = _extract_artifact_record(art_spec, base_dir=base_dir, charter_extract_metrics=pol_metrics)
        artifacts.append(rec)
        art_prov.append(prov)

    ext_checks, ext_prov = [], []
    for ec_spec in raw_manifest.get("externalChecks", []):
        rec, prov = _extract_external_check_record(ec_spec, base_dir=base_dir)
        ext_checks.append(rec)
        ext_prov.append(prov)

    evidence_pkg: dict[str, Any] = {
        "revision": str(raw_manifest.get("revision", mpath.stem)),
        "cad": cad_evidence,
        "runs": runs,
        "gci": gcis,
        "rkdPackages": rkd_pkgs,
        "artifacts": artifacts,
        "externalChecks": ext_checks,
    }

    if out_evidence is not None:
        out_evidence.parent.mkdir(parents=True, exist_ok=True)
        out_evidence.write_text(
            json.dumps({"charter": charter, "charter_sha256": charter_sha, "evidence": evidence_pkg}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    report = verify_package(
        charter,
        evidence_pkg,
        out_cert=out_cert,
        charter_sha256=charter_sha,
        lean_timeout_s=lean_timeout_s,
    )
    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 3)
    report["charter_path"] = str(cpath)
    report["manifest_path"] = str(mpath)
    report["extraction"] = {
        "step": step_report,
        "runs": run_prov,
        "gci": gci_prov,
        "rkdPackages": rkd_prov,
        "artifacts": art_prov,
        "externalChecks": ext_prov,
    }
    return report
