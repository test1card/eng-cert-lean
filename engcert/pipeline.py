#!/usr/bin/env python3
"""Hardened engineering & RKD audit pipeline (v4.3 / Triad 1.0).

Triad 1.0 upgrades:
  - Content verification of external tool reports (`triad_envelope.v1`, §3.3): `ownerTool`,
    `toolVersion`, `scope` (`check_type`), `modes_checked`, `checked_items`, `skipped_checks`,
    `open_limitations`, `status`, and `agent_assumption` detection are extracted strictly from
    the JSON report file on disk — NEVER trusted from `manifest.json`.
  - Cross-disciplinary Working Clearance (`working_clearance.v1`, §7) combining `MechDfX`
    `working_clearance_cad.v1` + `FEMis` `working_clearance_fem.v1` in exact micrometers.
  - First-class 3-valued Lean 4 kernel verdicts: `PROVED` (exit 0), `INDETERMINATE` (exit 3,
    kernel-proved `PackageIndeterminate` when uncertainty straddles a bound), `REFUTED` (exit 2).
  - Canonical `triad_requirement.v1` validation, `completeness_warnings`, and §10 engineering summary.
  - Python 3.11+ compatible (zero PEP 701 backslashes in f-string expressions).
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import time
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any

from engcert.fem_extractor import (
    PROVENANCE_KIND_MAP,
    UNCERTAINTY_KIND_MAP,
    UNIT_SCALES,
    extract_gci_study,
    extract_solver_clearance_closure_strict,
    extract_solver_run,
    normalize_unit_system,
)
from engcert.requirements import (
    assert_no_unconfirmed_requirement_provenance,
    build_engineering_summary,
    build_vcrm_coverage_data,
    canonical_charter_sha256,
    collect_failed_experimental_reqs,
    compute_completeness_warnings,
    compute_hardware_test_status,
    validate_triad_charter_alignment,
    validate_triad_requirement,
)
from engcert.rkd_extractor import extract_rkd_package
from engcert.step_extractor import extract_step_evidence, extract_step_group_clearance_um, sha256_file

ROOT = Path(__file__).resolve().parent.parent
VALID_GCI_STATUSES = {"pass", "marginal", "warn", "inconclusive", "reject"}
VALID_CHECK_STATUSES = {"pass", "qualified", "diagnostic", "warn", "fail", "inconclusive", "usageError"}
VALID_CAD_STATUSES = {"modeled", "consumable", "reference"}
VALID_QTY_KINDS = {"discrete", "continuousMilli", "asRequired"}
VALID_MODE_KINDS = {"physics", "rkd", "artifact"}
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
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
    "triadRequirements",
}
_MANIFEST_ALLOWED_KEYS = {
    "revision",
    "geometry",
    "runs",
    "gciStudies",
    "rkdPackages",
    "artifacts",
    "externalChecks",
    "workingClearances",
}


def load_strict_json(path: Path) -> Any:
    """Parse JSON fail-closed: reject duplicate keys, NaN/Infinity, and preserve exact Decimal digits (N7)."""
    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key {k!r} in {path}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-finite JSON constant {tok!r} forbidden in {path}")

    def _parse_dec(tok: str) -> Decimal:
        try:
            d = Decimal(tok)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid JSON number {tok!r} in {path}") from exc
        if not d.is_finite():
            raise ValueError(f"Non-finite JSON number {tok!r} in {path}")
        return d

    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_dup_pairs,
        parse_constant=_reject_const,
        parse_float=_parse_dec,
    )


def _json_decimal_default(obj: Any) -> Any:
    """Lossless JSON serializer for Decimal values preserved by `load_strict_json` (N7)."""
    if isinstance(obj, Decimal):
        if not obj.is_finite():
            raise ValueError(f"Non-finite Decimal {obj!r} cannot be serialized to JSON")
        f = float(obj)
        if not math.isfinite(f) or (obj != 0 and abs(obj.adjusted()) > 100) or Fraction(Decimal(str(f))) != Fraction(obj):
            raise ValueError(f"Precision loss serializing Decimal({obj!r}) to JSON float ({f!r})")
        return f
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def _strict_bool(v: Any, field: str) -> bool:
    if not isinstance(v, bool):
        raise ValueError(f"Expected strict JSON boolean for {field}, got {v!r}")
    return v


def _strict_int(v: Any, field: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError(f"Expected strict integer for {field}, got {v!r}")
    return v


def _is_hex64(s: Any) -> bool:
    return isinstance(s, str) and bool(_HEX64_RE.match(s))


def canonical_evidence_sha256(evidence_pkg: dict[str, Any]) -> str:
    """Compute canonical SHA-256 of an extracted EvidencePackage for tamper detection in `verify`."""
    raw = json.dumps(evidence_pkg, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _env_with_elan() -> dict[str, str]:
    env = os.environ.copy()
    elan_bin = Path.home() / ".elan" / "bin"
    if elan_bin.is_dir():
        env["PATH"] = f"{elan_bin}:{env.get('PATH', '')}"
    return env


def _lean_str(s: str) -> str:
    esc = s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{esc}"'


def _lean_str_list(xs: list[Any]) -> str:
    return "[" + ", ".join(_lean_str(str(x)) for x in xs) + "]"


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
    norm = normalize_unit_system(u)
    return f".{norm}"


def _lean_uncertainty_kind(k: Any) -> str:
    if not isinstance(k, str) or k not in UNCERTAINTY_KIND_MAP:
        raise ValueError(f"Invalid UncertaintyKind {k!r}; expected exact token in {sorted(UNCERTAINTY_KIND_MAP)}")
    return f".{UNCERTAINTY_KIND_MAP[k]}"


def _lean_uncertainty_kind_list(ks: list[Any]) -> str:
    return "[" + ", ".join(_lean_uncertainty_kind(k) for k in ks) + "]"


def _lean_provenance_kind(p: Any) -> str:
    if not isinstance(p, str) or p not in PROVENANCE_KIND_MAP:
        raise ValueError(f"Invalid ProvenanceKind {p!r}; expected exact token in {sorted(PROVENANCE_KIND_MAP)}")
    return f".{PROVENANCE_KIND_MAP[p]}"


def _lean_mode_spec(m: Any) -> str:
    if not isinstance(m, dict) or "name" not in m or "kind" not in m:
        raise ValueError(f"requiredModes entry must be {{'name': str, 'kind': 'physics'|'rkd'|'artifact'}}, got {m!r}")
    kind = str(m["kind"])
    if kind not in VALID_MODE_KINDS:
        raise ValueError(f"Invalid ModeKind {kind!r}; expected one of {sorted(VALID_MODE_KINDS)}")
    return f"{{ name := {_lean_str(str(m['name']))}, kind := .{kind} }}"


def _lean_metrics(ms: list[dict[str, Any]]) -> str:
    items: list[str] = []
    for m in ms:
        lo_v = m["value"]
        hi_v = m.get("hiVal", lo_v)
        if hi_v != lo_v:
            items.append(
                f"{{ key := {_lean_str(str(m['key']))}, value := {_lean_int(lo_v)}, hiVal := {_lean_int(hi_v)} }}"
            )
        else:
            items.append(f"{{ key := {_lean_str(str(m['key']))}, value := {_lean_int(lo_v)} }}")
    return "[" + ", ".join(items) + "]"


def _lean_intervals(ims: list[dict[str, Any]]) -> str:
    items = [
        "{ "
        f"metric := {_lean_str(str(m['metric']))}, "
        f"nominal := {_lean_int(m['nominal'])}, "
        f"halfWidth := {_lean_int(m['halfWidth'])}, "
        f"uncertaintyKind := {_lean_uncertainty_kind(m['uncertaintyKind'])}, "
        f"provenance := {_lean_provenance_kind(m['provenance'])} "
        "}"
        for m in ims
    ]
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


CANONICAL_JSON_ANALYSIS_KINDS: dict[str, str] = {
    "static": "static",
    "thermal": "thermal",
    "thermo_mechanical": "thermoMechanical",
    "modal": "modal",
    "buckling": "buckling",
    "unknown": "unknown",
}

_SOURCE_NSETS_METHODS = frozenset({"directional", "radial_xy", "radial_xz", "radial_yz", "omnidirectional"})
_SOURCE_NSETS_KEY_SETS = (
    frozenset({"nset_a", "nset_b", "method"}),
    frozenset({"nset_a", "nset_b", "method", "direction"}),
)

ANALYSIS_KIND_MAP: dict[str, str] = {
    **CANONICAL_JSON_ANALYSIS_KINDS,
    "thermoMechanical": "thermoMechanical",
}


def _lean_analysis_kind(k: Any) -> str:
    if not isinstance(k, str) or k not in ANALYSIS_KIND_MAP:
        raise ValueError(f"Unknown analysisKind {k!r}; expected one of {sorted(ANALYSIS_KIND_MAP)}")
    return f".{ANALYSIS_KIND_MAP[k]}"


def _normalize_part_group(raw: Any, field_name: str, *, allow_empty_on_invalid: bool = False) -> list[str]:
    """Triad 1.1 §1.3: Validate non-empty, duplicate-free, trimmed concrete part names (no wildcards `*`), canonically sorted."""
    if not isinstance(raw, list) or len(raw) == 0:
        if allow_empty_on_invalid:
            return []
        raise ValueError(f"{field_name} must be a non-empty list of concrete CAD part names, got {raw!r}")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip() or item != item.strip() or "*" in item:
            if allow_empty_on_invalid:
                return []
            raise ValueError(
                f"Invalid part name {item!r} in {field_name}; must be a trimmed concrete STEP solid name (no wildcards)."
            )
        if item in seen:
            if allow_empty_on_invalid:
                return []
            raise ValueError(f"Duplicate part name {item!r} in {field_name}.")
        seen.add(item)
        out.append(item)
    return sorted(out)


_CANONICAL_AXIS_DIRS = frozenset({"+x", "-x", "+y", "-y", "+z", "-z"})
_CANONICAL_DEC_TOK_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z")
_CAD_DERIVED_MEASUREMENT_SOURCES = frozenset({"step_occt", "cad_report", "cad_facts"})
_UNIT_NORM_SQ_LO = Fraction(999_998_000_001, 1_000_000_000_000)
_UNIT_NORM_SQ_HI = Fraction(1_000_002_000_001, 1_000_000_000_000)


def _is_ascii_visible_token(raw: Any) -> bool:
    """R4-11 + R5-09 (§8.2, §9.3): Non-empty visible ASCII non-whitespace token (`0x21..0x7E`, no U+00A0).
    Allows literal `*` and `?` in CalculiX NSET names without wildcard expansion (1:1 with FEMis and ccx)."""
    if not isinstance(raw, str) or not raw:
        return False
    return all(33 <= ord(ch) <= 126 for ch in raw)


def _is_ascii_trimmed_token(raw: Any) -> bool:
    """CAD part-name token check (`0x21..0x7E`, forbidding `*` and `?` wildcards)."""
    if not isinstance(raw, str) or not raw:
        return False
    return all(33 <= ord(ch) <= 126 and ch not in ("*", "?") for ch in raw)


_AXIS_RATVEC3: dict[str, tuple[int, int, int, int]] = {
    "+x": (1, 0, 0, 1),
    "-x": (-1, 0, 0, 1),
    "+y": (0, 1, 0, 1),
    "-y": (0, -1, 0, 1),
    "+z": (0, 0, 1, 1),
    "-z": (0, 0, -1, 1),
}
_NON_DIR_CLOSURE_METHODS = frozenset({"radial_xy", "radial_xz", "radial_yz", "omnidirectional"})


def _parse_direction_to_ratvec3(raw: Any) -> tuple[int, int, int, int]:
    """Triad 1.2 §7.2: Parse §8.1 direction token into exact reduced `(nx, ny, nz, den)` for Lean `RatVec3`.
    Returns `(0, 0, 0, 0)` on invalid syntax (den=0 -> `RatVec3.isUnit = false` in Lean kernel)."""
    if not isinstance(raw, str) or not raw or not _is_ascii_visible_token(raw):
        return (0, 0, 0, 0)
    if raw in _AXIS_RATVEC3:
        return _AXIS_RATVEC3[raw]
    parts = raw.split(",")
    if len(parts) != 3:
        return (0, 0, 0, 0)
    fracs: list[Fraction] = []
    for p in parts:
        if not _CANONICAL_DEC_TOK_RE.match(p):
            return (0, 0, 0, 0)
        try:
            d = Decimal(p)
        except InvalidOperation:
            return (0, 0, 0, 0)
        if not d.is_finite():
            return (0, 0, 0, 0)
        fracs.append(Fraction(d))
    den = math.lcm(fracs[0].denominator, fracs[1].denominator, fracs[2].denominator)
    nx = int(fracs[0] * den)
    ny = int(fracs[1] * den)
    nz = int(fracs[2] * den)
    g = math.gcd(abs(nx), abs(ny), abs(nz), den)
    if g > 1:
        nx //= g
        ny //= g
        nz //= g
        den //= g
    return (nx, ny, nz, den)


def _lean_ratvec3(v: tuple[int, int, int, int]) -> str:
    nx, ny, nz, den = v
    return f"{{ nx := {_lean_int(nx)}, ny := {_lean_int(ny)}, nz := {_lean_int(nz)}, den := {_lean_nat(den)} }}"


def _parse_qoi_clearance_orientation(qoi_key: Any) -> tuple[str, str, str, tuple[int, int, int, int]]:
    """Triad 1.2 §7.2: Parse GCI `clearance_closure_<mid>_um:<nsetA>:<nsetB>` into `(method, nsetA, nsetB, RatVec3)`."""
    if not isinstance(qoi_key, str) or not qoi_key.startswith("clearance_closure_") or "_um:" not in qoi_key:
        return ("", "", "", (0, 0, 0, 0))
    idx = qoi_key.find("_um:")
    mid = qoi_key[len("clearance_closure_"):idx]
    rest = qoi_key[idx + len("_um:"):]
    parts = rest.split(":")
    if len(parts) != 2:
        return ("", "", "", (0, 0, 0, 0))
    q_a, q_b = parts[0], parts[1]
    if not _is_ascii_visible_token(q_a) or not _is_ascii_visible_token(q_b):
        return ("", "", "", (0, 0, 0, 0))
    if mid in _NON_DIR_CLOSURE_METHODS:
        return (mid, q_a, q_b, (0, 0, 0, 0))
    q_dir = {"x": "+x", "y": "+y", "z": "+z"}.get(mid, mid)
    vec = _parse_direction_to_ratvec3(q_dir)
    if vec[3] <= 0:
        return ("", "", "", (0, 0, 0, 0))
    return ("directional", q_a, q_b, vec)


def _is_valid_canonical_direction(raw: Any) -> bool:
    """R3-12 + R4-12 (§8.1, 1:1 with FEMis & Lean): ONLY signed Cartesian axes `±x/±y/±z` or
    canonical unit normal `nx,ny,nz` matching `^-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?$` with
    `(1 - 10^-6)^2 <= nx^2 + ny^2 + nz^2 <= (1 + 10^-6)^2`."""
    if not isinstance(raw, str) or not raw or not _is_ascii_visible_token(raw):
        return False
    if raw in _CANONICAL_AXIS_DIRS:
        return True
    parts = raw.split(",")
    if len(parts) != 3:
        return False
    nums: list[Fraction] = []
    for p in parts:
        if not _CANONICAL_DEC_TOK_RE.match(p):
            return False
        try:
            d = Decimal(p)
        except InvalidOperation:
            return False
        if not d.is_finite():
            return False
        nums.append(Fraction(d))
    norm_sq = nums[0] * nums[0] + nums[1] * nums[1] + nums[2] * nums[2]
    return _UNIT_NORM_SQ_LO <= norm_sq <= _UNIT_NORM_SQ_HI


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
    if t == "intervalUpperBound":
        kinds = req.get("allowedUncertaintyKinds", req.get("allowedKinds", []))
        return (
            f".intervalUpperBound {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} "
            f"{_lean_str(req['metric'])} {_lean_int(req['limit'])} {_lean_uncertainty_kind_list(kinds)}"
        )
    if t == "intervalLowerBound":
        kinds = req.get("allowedUncertaintyKinds", req.get("allowedKinds", []))
        return (
            f".intervalLowerBound {rid} {_lean_str(req['mode'])} {_lean_str(req['runId'])} "
            f"{_lean_str(req['metric'])} {_lean_int(req['limit'])} {_lean_uncertainty_kind_list(kinds)}"
        )
    if t == "workingClearance":
        kinds = req.get("allowedUncertaintyKinds", req.get("allowedKinds", []))
        solver_run_id = str(req.get("solverRunId") or "")
        exp_a = _normalize_part_group(req.get("expectedGroupA"), f"requirements[{req['reqId']}].expectedGroupA", allow_empty_on_invalid=True)
        exp_b = _normalize_part_group(req.get("expectedGroupB"), f"requirements[{req['reqId']}].expectedGroupB", allow_empty_on_invalid=True)
        # R3-12: Pass raw Charter orientation fields WITHOUT silent strip/prefix normalization!
        gci_sid = req.get("gciStudyId") if isinstance(req.get("gciStudyId"), str) else ""
        exp_na = req.get("nsetA") if isinstance(req.get("nsetA"), str) else ""
        exp_nb = req.get("nsetB") if isinstance(req.get("nsetB"), str) else ""
        exp_cm = req.get("closureMode") if isinstance(req.get("closureMode"), str) else ""
        exp_dir = req.get("direction") if isinstance(req.get("direction"), str) else ""
        exp_vec = _parse_direction_to_ratvec3(exp_dir) if exp_dir else (0, 0, 0, 0)
        return (
            f".workingClearance {rid} {_lean_str(req['mode'])} {_lean_str(req['clearanceId'])} "
            f"{_lean_str(solver_run_id)} {_lean_str_list(exp_a)} {_lean_str_list(exp_b)} "
            f"{_lean_int(req['gReqUm'])} {_lean_uncertainty_kind_list(kinds)} "
            f"{_lean_str(gci_sid)} {_lean_str(exp_na)} {_lean_str(exp_nb)} "
            f"{_lean_str(exp_cm)} {_lean_str(exp_dir)} {_lean_ratvec3(exp_vec)}"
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
        req_items = list(req.get("requiredItems", []))
        allowed_skipped = list(req.get("allowedSkipped", []))
        bound_rkd = str(req.get("boundRkdPackageId") or "").strip()
        return (
            f".externalCheckPassed {rid} {_lean_str(req['mode'])} {_lean_str(req['checkId'])} "
            f"{_lean_str(req['expectedOwner'])} {_lean_str(req['expectedScope'])} {_lean_bool(aw)} "
            f"{_lean_str_list(req_items)} {_lean_str_list(allowed_skipped)} {_lean_str(bound_rkd)}"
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
        qk = str(b.get("qtyKind", "discrete"))
        if qk not in VALID_QTY_KINDS:
            raise ValueError(f"Invalid qtyKind {qk!r}")
        ar_raw = b.get("arJustification", "")
        if not isinstance(ar_raw, str):
            raise ValueError(f"bomItems[{b['partNumber']}].arJustification must be a string, got {ar_raw!r}")
        # E7: strip Unicode whitespace (incl. U+00A0, U+2003) & BOM before Lean serialization
        ar_just = ar_raw.strip().strip("\ufeff").strip()
        boms.append(
            f"{{ partNumber := {_lean_str(b['partNumber'])}, balloon := {_lean_str(b['balloon'])}, "
            f"qty := {_lean_nat(b['qty'])}, qtyKind := .{qk}, arJustification := {_lean_str(ar_just)}, "
            f"massEachMg := {_lean_nat(b['massEachMg'])}, material := {_lean_str(b['material'])}, cadStatus := .{st} }}"
        )
    calls = []
    for c in r.get("drawingCallouts", []):
        qk = str(c.get("qtyKind", "discrete"))
        if qk not in VALID_QTY_KINDS:
            raise ValueError(f"Invalid callout qtyKind {qk!r}")
        calls.append(
            f"{{ balloon := {_lean_str(c['balloon'])}, partNumber := {_lean_str(c['partNumber'])}, "
            f"qty := {_lean_nat(c['qty'])}, qtyKind := .{qk}, material := {_lean_str(c['material'])} }}"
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
    miss_mass = _lean_str_list(list(r.get("missingMassItems", [])))
    boms_str = ", ".join(boms)
    calls_str = ", ".join(calls)
    return (
        "    {\n"
        f"      packageId := {_lean_str(r['packageId'])},\n"
        f"      packageSha256 := {_lean_str(r['packageSha256'])},\n"
        f"      embeddedCadStepSha := {_lean_str(r['embeddedCadStepSha'])},\n"
        f"      revision := {_lean_str(str(r.get('revision', '')).strip())},\n"
        f"      declaredTotalMassMg := {_lean_nat(r['declaredTotalMassMg'])},\n"
        f"      sourceDigests := [{srcs}],\n"
        f"      cadParts := [{cads}],\n"
        f"      bomItems := [{boms_str}],\n"
        f"      drawingCallouts := [{calls_str}],\n"
        f"      schematicDesigs := [{schs}],\n"
        f"      bomDesigs := [{bdes}],\n"
        f"      citedStandards := [{stds}],\n"
        f"      missingMassItems := {miss_mass}\n"
        "    }"
    )


def _lean_working_clearance(wc: dict[str, Any]) -> str:
    c = wc["cad"]
    f = wc["fem"]
    cad_ga = _normalize_part_group(c.get("groupA"), "cad.groupA", allow_empty_on_invalid=True)
    cad_gb = _normalize_part_group(c.get("groupB"), "cad.groupB", allow_empty_on_invalid=True)
    fem_ga = _normalize_part_group(f.get("groupA"), "fem.groupA", allow_empty_on_invalid=True)
    fem_gb = _normalize_part_group(f.get("groupB"), "fem.groupB", allow_empty_on_invalid=True)
    # R3-09: NEVER silently default missing `liveDgUm` to 0!
    if "liveDgUm" not in f:
        raise ValueError(f"workingClearances[{wc['clearanceId']}].fem.liveDgUm is required (cannot default to 0).")
    live_dg_val = _lean_int(f["liveDgUm"])
    live_dg_verified = _strict_bool(
        f.get("liveDgVerified", False),
        f"workingClearances[{wc['clearanceId']}].fem.liveDgVerified",
    )
    # R3-12: Pass raw sourceNset* strings WITHOUT silent stripping/normalization!
    s_na = f.get("sourceNsetA") if isinstance(f.get("sourceNsetA"), str) else ""
    s_nb = f.get("sourceNsetB") if isinstance(f.get("sourceNsetB"), str) else ""
    s_cm = f.get("sourceMethod") if isinstance(f.get("sourceMethod"), str) else ""
    s_dir = f.get("sourceDirection") if isinstance(f.get("sourceDirection"), str) else ""
    s_vec = _parse_direction_to_ratvec3(s_dir) if s_dir else (0, 0, 0, 0)
    return (
        "    {\n"
        f"      clearanceId := {_lean_str(wc['clearanceId'])},\n"
        "      cad := {\n"
        f"        clearanceId := {_lean_str(c['clearanceId'])},\n"
        f"        cadSha256 := {_lean_str(c['cadSha256'])},\n"
        f"        reportSha256 := {_lean_str(c['reportSha256'])},\n"
        f"        revision := {_lean_str(str(c.get('revision', '')).strip())},\n"
        f"        groupA := {_lean_str_list(cad_ga)},\n"
        f"        groupB := {_lean_str_list(cad_gb)},\n"
        f"        gCadMinUm := {_lean_int(c['gCadMinUm'])},\n"
        f"        dgMfgUm := {_lean_int(c['dgMfgUm'])},\n"
        f"        dgAsmUm := {_lean_int(c['dgAsmUm'])},\n"
        f"        provGCad := {_lean_provenance_kind(c['provGCad'])},\n"
        f"        provDgMfg := {_lean_provenance_kind(c['provDgMfg'])},\n"
        f"        provDgAsm := {_lean_provenance_kind(c['provDgAsm'])},\n"
        f"        envelopeValid := {_lean_bool(_strict_bool(c['envelopeValid'], 'cad.envelopeValid'))}\n"
        "      },\n"
        "      fem := {\n"
        f"        clearanceId := {_lean_str(f['clearanceId'])},\n"
        f"        cadSha256 := {_lean_str(f['cadSha256'])},\n"
        f"        solverSha256 := {_lean_str(f['solverSha256'])},\n"
        f"        reportSha256 := {_lean_str(f['reportSha256'])},\n"
        f"        revision := {_lean_str(str(f.get('revision', '')).strip())},\n"
        f"        mode := {_lean_str(f['mode'])},\n"
        f"        groupA := {_lean_str_list(fem_ga)},\n"
        f"        groupB := {_lean_str_list(fem_gb)},\n"
        f"        analysisKind := {_lean_analysis_kind(f.get('analysisKind', 'unknown'))},\n"
        f"        sourceNsetA := {_lean_str(s_na)},\n"
        f"        sourceNsetB := {_lean_str(s_nb)},\n"
        f"        sourceMethod := {_lean_str(s_cm)},\n"
        f"        sourceDirection := {_lean_str(s_dir)},\n"
        f"        sourceDirVec := {_lean_ratvec3(s_vec)},\n"
        f"        liveDgVerified := {_lean_bool(live_dg_verified)},\n"
        f"        liveDgUm := {live_dg_val},\n"
        f"        dgThermalUm := {_lean_int(f['dgThermalUm'])},\n"
        f"        dgMechUm := {_lean_int(f['dgMechUm'])},\n"
        f"        uNumUm := {_lean_int(f['uNumUm'])},\n"
        f"        uncertaintyKind := {_lean_uncertainty_kind(f['uncertaintyKind'])},\n"
        f"        provDgThermal := {_lean_provenance_kind(f['provDgThermal'])},\n"
        f"        provDgMech := {_lean_provenance_kind(f['provDgMech'])},\n"
        f"        provUNum := {_lean_provenance_kind(f['provUNum'])},\n"
        f"        femQualified := {_lean_bool(_strict_bool(f['femQualified'], 'fem.femQualified'))},\n"
        f"        envelopeValid := {_lean_bool(_strict_bool(f['envelopeValid'], 'fem.envelopeValid'))}\n"
        "      }\n"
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

    run_lines = []
    for r in pkg.get("runs", []):
        rid_lbl = r["runId"]
        hp_static = _strict_bool(
            r.get("hasPrestressedStaticStep", False),
            f"runs[{rid_lbl}].hasPrestressedStaticStep",
        )
        run_lines.append(
            "    {\n"
            f"      runId := {_lean_str(r['runId'])},\n"
            f"      mode := {_lean_str(r['mode'])},\n"
            f"      solver := {_lean_str(r['solver'])},\n"
            f"      unitSystem := {_lean_unit_system(r['unitSystem'])},\n"
            f"      bundleSha256 := {_lean_str(r['bundleSha256'])},\n"
            f"      primaryFileSha256 := {_lean_str(str(r.get('primaryFileSha256', '')))},\n"
            f"      cadHash := {_lean_str(r['cadHash'])},\n"
            f"      analysisKind := {_lean_analysis_kind(r.get('analysisKind', 'unknown'))},\n"
            f"      hasPrestressedStaticStep := {_lean_bool(hp_static)},\n"
            f"      runCompleted := {_lean_bool(_strict_bool(r['runCompleted'], 'runCompleted'))},\n"
            f"      solverErrors := {_lean_nat(r['solverErrors'])},\n"
            f"      metrics := {_lean_metrics(r.get('metrics', []))},\n"
            f"      intervals := {_lean_intervals(r.get('intervals', []))}\n"
            "    }"
        )

    gci_lines = []
    for g in pkg.get("gci", []):
        st = str(g["status"]).lower()
        if st not in VALID_GCI_STATUSES:
            raise ValueError(f"Invalid GCI status {st!r}")
        q_meth, q_na, q_nb, q_vec = _parse_qoi_clearance_orientation(g.get("qoiKey"))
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
            f"      gciFinePpm := {_lean_nat(g.get('gciFinePpm', 0))},\n"
            f"      gciFineAbsUmCeil := {_lean_nat(g.get('gciFineAbsUmCeil', 0))},\n"
            f"      formalOrderMilli := {_lean_nat(g['formalOrderMilli'])},\n"
            f"      status := .{st},\n"
            f"      h1Micro := {_lean_nat(g.get('h1Micro', 0))},\n"
            f"      h2Micro := {_lean_nat(g.get('h2Micro', 0))},\n"
            f"      h3Micro := {_lean_nat(g.get('h3Micro', 0))},\n"
            f"      f1Pm := {_lean_int(g.get('f1Pm', 0))},\n"
            f"      f2Pm := {_lean_int(g.get('f2Pm', 0))},\n"
            f"      f3Pm := {_lean_int(g.get('f3Pm', 0))},\n"
            f"      gciFsNum := {_lean_nat(g.get('gciFsNum', 125))},\n"
            f"      gciFsDen := {_lean_nat(g.get('gciFsDen', 100))},\n"
            f"      pLowerNum := {_lean_nat(g.get('pLowerNum', 0))},\n"
            f"      pLowerDen := {_lean_nat(g.get('pLowerDen', 1))},\n"
            f"      r21PowLoNum := {_lean_nat(g.get('r21PowLoNum', 0))},\n"
            f"      r21PowLoDen := {_lean_nat(g.get('r21PowLoDen', 1))},\n"
            f"      r21PowHiNum := {_lean_nat(g.get('r21PowHiNum', 0))},\n"
            f"      r21PowHiDen := {_lean_nat(g.get('r21PowHiDen', 1))},\n"
            f"      r32PowHiNum := {_lean_nat(g.get('r32PowHiNum', 0))},\n"
            f"      r32PowHiDen := {_lean_nat(g.get('r32PowHiDen', 1))},\n"
            f"      qoiMethod := {_lean_str(q_meth)},\n"
            f"      qoiNsetA := {_lean_str(q_na)},\n"
            f"      qoiNsetB := {_lean_str(q_nb)},\n"
            f"      qoiDirVec := {_lean_ratvec3(q_vec)}\n"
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
        # P0-5 fix: NO permissive defaults! Stripping `envelopeStatusOk` or `hasAgentAssumption` MUST fail closed!
        if "envelopeStatusOk" not in ec or "hasAgentAssumption" not in ec:
            raise ValueError(
                f"External check '{ec.get('checkId')}' is missing mandatory security field "
                "`envelopeStatusOk` or `hasAgentAssumption`."
            )
        env_ok = _strict_bool(ec["envelopeStatusOk"], f"externalChecks[{ec['checkId']}].envelopeStatusOk")
        has_aa = _strict_bool(ec["hasAgentAssumption"], f"externalChecks[{ec['checkId']}].hasAgentAssumption")
        ext_lines.append(
            "    {\n"
            f"      checkId := {_lean_str(ec['checkId'])},\n"
            f"      ownerTool := {_lean_str(ec['ownerTool'])},\n"
            f"      toolVersion := {_lean_str(ec['toolVersion'])},\n"
            f"      scope := {_lean_str(ec['scope'])},\n"
            f"      revision := {_lean_str(str(ec.get('revision', '')))},\n"
            f"      inputSha256 := {_lean_str(ec['inputSha256'])},\n"
            f"      reportSha256 := {_lean_str(ec['reportSha256'])},\n"
            f"      cadHash := {_lean_str(ec['cadHash'])},\n"
            f"      modesChecked := {_lean_str_list(ec.get('modesChecked', []))},\n"
            f"      checkedItems := {_lean_str_list(ec.get('checkedItems', []))},\n"
            f"      skippedChecks := {_lean_str_list(ec.get('skippedChecks', []))},\n"
            f"      openLimitations := {_lean_str_list(ec.get('openLimitations', []))},\n"
            f"      envelopeStatusOk := {_lean_bool(env_ok)},\n"
            f"      hasAgentAssumption := {_lean_bool(has_aa)},\n"
            f"      status := .{st}\n"
            "    }"
        )

    wc_lines = [_lean_working_clearance(wc) for wc in pkg.get("workingClearances", [])]

    runs_body = ",\n".join(run_lines)
    gci_body = ",\n".join(gci_lines)
    rkd_body = ",\n".join(rkd_lines)
    arts_body = ",\n".join(art_lines)
    exts_body = ",\n".join(ext_lines)
    wcs_body = ",\n".join(wc_lines)
    failed_hw_reqs = collect_failed_experimental_reqs(charter)
    vcrm_data = build_vcrm_coverage_data(charter, evidence=pkg)
    vcrm_entries_lean = ",\n    ".join(
        f"{{ reqId := {_lean_str(e['reqId'])}, mode := {_lean_str(e['mode'])}, stage := {_lean_str(e['stage'])}, "
        f"excluded := {_lean_bool(e['excluded'])}, exclusionReason := {_lean_str(e['exclusionReason'])}, "
        f"importedAnalysisFailed := {_lean_bool(e['importedAnalysisFailed'])}, "
        f"experimentalFailed := {_lean_bool(e['experimentalFailed'])}, "
        f"criterionMetric := {_lean_str(e['criterionMetric'])}, "
        f"criterionOp := .{e['criterionOp']}, "
        f"criterionLimitNum := {_lean_int(e['criterionLimitNum'])}, "
        f"criterionLimitDen := {_lean_nat(e['criterionLimitDen'])}, "
        f"criterionTolNum := {_lean_nat(e['criterionTolNum'])}, "
        f"criterionTolDen := {_lean_nat(e['criterionTolDen'])}, "
        f"ownerTool := {_lean_str(e['ownerTool'])}, "
        f"targetObject := {_lean_str(e['targetObject'])} }}"
        for e in vcrm_data["vcrmEntries"]
    )
    vcrm_bindings_lean = ", ".join(
        f"({_lean_str(rid)}, {_lean_str_list(cids)})" for rid, cids in vcrm_data["vcrmBindings"]
    )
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
  ],
  failedExperimentalReqs := {_lean_str_list(failed_hw_reqs)},
  vcrmEntries := [
    {vcrm_entries_lean}
  ],
  vcrmBindings := [{vcrm_bindings_lean}]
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
  ],
  workingClearances := [
{wcs_body}
  ]
}}
"""


def _ensure_spec_built(env: dict[str, str]) -> None:
    olean = ROOT / ".lake" / "build" / "lib" / "lean" / "EngCert" / "Spec.olean"
    spec_files = [
        ROOT / "EngCert" / "Core" / "Units.lean",
        ROOT / "EngCert" / "Core" / "Physics.lean",
        ROOT / "EngCert" / "Core" / "Intervals.lean",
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
    """P1 fix: inspect ONLY the `#print axioms` line(s) for `theorem_name` (never `#eval` diagnostic strings!)."""
    no_ax_line = f"'{theorem_name}' does not depend on any axioms"
    dep_prefix = f"'{theorem_name}' depends on axioms:"
    for line in stdout.splitlines():
        s = line.strip()
        if s == no_ax_line:
            return True, []
        if s.startswith(dep_prefix):
            ax_part = s[len(dep_prefix):].strip().strip("[]")
            axioms = [a.strip() for a in ax_part.split(",") if a.strip()]
            if any(bad in ax for ax in axioms for bad in ("sorryAx", "ofReduceBool", "trustCompiler")):
                return False, ["FORBIDDEN_AXIOM"]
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
    # P1 fix: remove any stale green certificate BEFORE any validation/extraction error can abort!
    if out_cert is not None:
        out_cert.unlink(missing_ok=True)
    vtreqs: list[dict[str, Any]] = []
    if charter.get("triadRequirements"):
        vtreqs = [validate_triad_requirement(r, idx=i) for i, r in enumerate(charter["triadRequirements"])]
        validate_triad_charter_alignment(vtreqs, list(charter.get("requirements", [])))
    _validate_charter_artifact_policies(charter, vtreqs)
    assert_no_unconfirmed_requirement_provenance(charter)

    env = _env_with_elan()
    if shutil.which("lake", path=env.get("PATH")) is None:
        raise RuntimeError("Lean 4 `lake` binary not found on PATH or ~/.elan/bin")

    _ensure_spec_built(env)
    defs = render_lean_defs(charter, pkg, charter_sha256=charter_sha256)
    comp_warnings = compute_completeness_warnings(charter)
    vcrm_cov = build_vcrm_coverage_data(charter, evidence=pkg)
    hw_test_status = compute_hardware_test_status(charter)

    def _finalize(rep: dict[str, Any]) -> dict[str, Any]:
        rep["charter_canonical_sha256"] = canonical_charter_sha256(charter)
        rep["coverage_status"] = vcrm_cov["coverage_status"]
        rep["uncovered_vcrm_ids"] = vcrm_cov["uncovered_vcrm_ids"]
        rep["excluded_vcrm_ids"] = vcrm_cov["excluded_vcrm_ids"]
        rep["excluded_requirements"] = vcrm_cov["excluded_requirements"]
        rep["analysis_status"] = rep["outcome"]
        rep["hardware_test_status"] = hw_test_status
        rep["human_signoff_status"] = "REQUIRED"
        rep["completeness_warnings"] = comp_warnings
        rep["engineering_summary"] = build_engineering_summary(charter, rep)
        return rep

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
        return _finalize(
            {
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
        )

    ax_ok, axioms = _audit_theorem_axioms(res.stdout, "certificate")
    no_sorry = "sorry" not in res.stderr.lower()

    if res.returncode == 0 and ax_ok and no_sorry:
        if out_cert is not None:
            out_cert.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                "w", suffix=".lean.tmp", dir=out_cert.parent, encoding="utf-8", delete=False
            ) as tf:
                tf.write(cert_src)
                tmp_cert = Path(tf.name)
            os.replace(tmp_cert, out_cert)
        return _finalize(
            {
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
        )

    # Remove any stale green Cert.lean from a previous run!
    if out_cert is not None:
        out_cert.unlink(missing_ok=True)

    # Check kernel-proved 3-valued `PackageIndeterminate` when charter has interval/clearance requirements
    has_interval_reqs = any(
        r.get("type") in ("intervalUpperBound", "intervalLowerBound", "workingClearance")
        for r in charter.get("requirements", [])
    )
    if has_interval_reqs:
        ind_src = (
            defs
            + "\ntheorem indeterminate : PackageIndeterminate charter evidence := by\n  decide\n\n"
            + "#print axioms indeterminate\n"
            + "#eval diagnosePackage charter evidence\n"
        )
        t_ind = time.perf_counter()
        res_ind = _run_lean_file(ind_src, env, timeout_s=lean_timeout_s)
        elapsed_s += time.perf_counter() - t_ind
        if res_ind is None:
            return _finalize(
                {
                    "status": "INDETERMINATE",
                    "outcome": "INDETERMINATE",
                    "verdict": "NO-GO",
                    "kernel_verified": False,
                    "axioms": [],
                    "charter_sha256": charter_sha256 or None,
                    "lean_elapsed_s": round(elapsed_s, 3),
                    "project": charter["projectName"],
                    "revision": pkg.get("revision", "unknown"),
                    "open_obligations": [f"[LEAN/TIMEOUT] Lean 4 indeterminate check exceeded {lean_timeout_s}s timeout."],
                    "cert_path": None,
                }
            )
        ind_ax_ok, ind_axioms = _audit_theorem_axioms(res_ind.stdout, "indeterminate")
        if res_ind.returncode == 0 and ind_ax_ok and "sorry" not in res_ind.stderr.lower():
            eval_lines = [
                ln for ln in res_ind.stdout.splitlines()
                if "does not depend on any axioms" not in ln and "depends on axioms:" not in ln
            ]
            obligations = _parse_lean_diag_list("\n".join(eval_lines))
            return _finalize(
                {
                    "status": "INDETERMINATE",
                    "outcome": "INDETERMINATE",
                    "verdict": "NO-GO",
                    "kernel_verified": True,
                    "axioms": ind_axioms,
                    "charter_sha256": charter_sha256 or None,
                    "lean_elapsed_s": round(elapsed_s, 3),
                    "project": charter["projectName"],
                    "revision": pkg.get("revision", "unknown"),
                    "open_obligations": obligations,
                    "cert_path": None,
                }
            )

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
        return _finalize(
            {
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
        )

    ref_ax_ok, ref_axioms = _audit_theorem_axioms(res_ref.stdout, "refuted")
    eval_lines = [
        ln for ln in res_ref.stdout.splitlines()
        if "does not depend on any axioms" not in ln and "depends on axioms:" not in ln
    ]
    obligations = _parse_lean_diag_list("\n".join(eval_lines))
    if not obligations and res.stderr.strip():
        obligations = [res.stderr.strip()]

    kernel_refuted = bool(res_ref.returncode == 0 and ref_ax_ok)
    return _finalize(
        {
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
    )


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


def _subtree_has_agent_assumption(obj: Any) -> bool:
    """Recursively scan an entire provenance subtree (arbitrary dict/list depth) for `agent_assumption`."""
    if isinstance(obj, str):
        return obj.strip().lower() == "agent_assumption"
    if isinstance(obj, dict):
        return any(_subtree_has_agent_assumption(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_subtree_has_agent_assumption(v) for v in obj)
    return False


def _contains_agent_assumption(obj: Any) -> bool:
    """Recursively detect any unconfirmed `agent_assumption` provenance inside a tool report JSON."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("provenance", "parameter_provenance", "source_provenance"):
                if _subtree_has_agent_assumption(v):
                    return True
            if _contains_agent_assumption(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_agent_assumption(item):
                return True
    return False


_PHYSICAL_METRIC_SUFFIXES = (
    "_mW", "_W", "_mN", "_N", "_um", "_mm", "_m", "_mK", "_K", "_degC",
    "_kPa", "_MPa", "_Pa", "_mHz", "_Hz", "_g", "_kg", "_mg", "_mm3",
    "_milli", "_pct", "_permille",
)


def _is_allowed_bool_flag_metric(metric_key: str) -> bool:
    """V3: Only dimensionless logical flags (e.g. `all_pass`) may use JSON booleans or `type='bool'`."""
    if any(metric_key.endswith(sfx) for sfx in _PHYSICAL_METRIC_SUFFIXES):
        return False
    return (
        metric_key in ("all_pass", "passed", "ok")
        or metric_key.startswith(("is_", "has_"))
        or metric_key.endswith(("_pass", "_ok", "_flag", "_bool"))
    )


def _validate_charter_artifact_policies(
    charter: dict[str, Any],
    validated_triad_reqs: list[dict[str, Any]],
) -> None:
    """V3: Reject `type='bool'` on physical/dimensional artifact metrics or non-boolean requirements BEFORE extraction."""
    art_policies = charter.get("artifactPolicies") or {}
    if not isinstance(art_policies, dict):
        return
    reqs = list(charter.get("requirements", []))
    treq_by_id = {str(t["id"]): t for t in validated_triad_reqs}
    for aid, pol in art_policies.items():
        if not isinstance(pol, dict):
            continue
        em = pol.get("extractMetrics")
        if not isinstance(em, dict):
            continue
        for mkey, spec_val in em.items():
            explicit_type = ""
            has_numeric_opts = False
            if isinstance(spec_val, dict):
                explicit_type = str(spec_val.get("type") or "").strip().lower()
                has_numeric_opts = ("scale" in spec_val) or ("round" in spec_val)
            if explicit_type not in ("", "bool", "number"):
                raise ValueError(f"Unsupported artifact metric type {explicit_type!r} on '{aid}.{mkey}'")
            if explicit_type == "bool":
                if has_numeric_opts:
                    raise ValueError(f"Boolean artifact metric '{aid}.{mkey}' cannot specify numeric scale/round options.")
                if not _is_allowed_bool_flag_metric(mkey):
                    raise ValueError(
                        f"Physical/non-boolean artifact metric '{aid}.{mkey}' cannot declare type='bool'."
                    )
                for req in reqs:
                    if req.get("type") == "artifactBound" and req.get("artifactId") == aid and req.get("metric") == mkey:
                        min_v = int(req["minVal"])
                        max_v = int(req["maxVal"])
                        if min_v < 0 or max_v > 1:
                            raise ValueError(
                                f"Boolean artifact metric '{aid}.{mkey}' incompatible with artifactBound [{min_v}, {max_v}] "
                                f"on requirement '{req.get('reqId')}' (must be within [0, 1])."
                            )
                        treq = treq_by_id.get(str(req.get("reqId")))
                        if treq is not None and str((treq.get("criterion") or {}).get("unit") or "") != "dimensionless":
                            raise ValueError(
                                f"Dimensional triad requirement '{treq['id']}' (unit={treq['criterion']['unit']!r}) "
                                f"cannot bind to boolean artifact metric '{aid}.{mkey}'."
                            )


def _extract_artifact_record(
    spec: dict[str, Any],
    *,
    base_dir: Path,
    charter_extract_metrics: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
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
        # Pass-2 P1 fix: cadStepShaKeys MUST NOT override a conflicting canonical cad_sha256 on the artifact!
        if isinstance(payload, dict) and cad_hash:
            for canonical_cad in (
                payload.get("cad_sha256"),
                (payload.get("triad_envelope") or {}).get("cad_sha256") if isinstance(payload.get("triad_envelope"), dict) else None,
            ):
                if canonical_cad is not None and str(canonical_cad).strip() and str(canonical_cad).strip().lower() != cad_hash.lower():
                    cad_hash = ""
                    break
    elif spec.get("provenanceManifestPath"):
        ppath = _resolve_path(spec["provenanceManifestPath"], base_dir)
        if ppath.is_file():
            pm = load_strict_json(ppath)
            if str(pm.get("artifact_sha256", "")) == art_sha:
                cad_hash = str(pm.get("step_sha256", ""))

    # P0-2 fix: reject artifact JSON containing unconfirmed `agent_assumption` OR explicit `DIAGNOSTIC`/`FAIL`/`INCONCLUSIVE` status!
    has_aa = _contains_agent_assumption(payload)
    bad_status = False
    if isinstance(payload, dict):
        for st_val in (
            payload.get("status"),
            (payload.get("triad_envelope") or {}).get("status") if isinstance(payload.get("triad_envelope"), dict) else None,
        ):
            if st_val is not None and str(st_val).strip().upper() not in ("PASS", "QUALIFIED"):
                bad_status = True
    if has_aa or bad_status:
        cad_hash = ""

    def _to_exact_art_frac(v: Any, field_name: str) -> Fraction:
        if isinstance(v, bool) or v is None:
            raise ValueError(f"Non-numeric artifact {field_name}: {v!r}")
        if isinstance(v, Decimal):
            if not v.is_finite() or (v != 0 and abs(v.adjusted()) > 100):
                raise ValueError(f"Non-finite or overflow artifact {field_name}: {v!r}")
            return Fraction(v)
        if isinstance(v, int):
            if abs(v) > 10**100:
                raise ValueError(f"Overflow artifact {field_name}: {v!r}")
            return Fraction(v)
        if isinstance(v, float):
            if not math.isfinite(v) or abs(v) > 1e100:
                raise ValueError(f"Non-finite artifact {field_name}: {v!r}")
            return Fraction(Decimal(str(v)))
        raise ValueError(f"Artifact metric '{field_name}' must be numeric, got {type(v).__name__}")

    metrics: dict[str, int] = {}
    exact_bounds: dict[str, tuple[int, int]] = {}
    for metric_key, spec_val in (charter_extract_metrics or {}).items():
        if isinstance(spec_val, dict):
            json_keys = list(spec_val["keys"])
            scale_raw = spec_val.get("scale", 1)
            rmode = str(spec_val.get("round", "round"))
            explicit_type = str(spec_val.get("type") or "").strip().lower()
            has_numeric_opts = ("scale" in spec_val) or ("round" in spec_val)
        else:
            json_keys = list(spec_val)
            scale_raw = 1
            rmode = "round"
            explicit_type = ""
            has_numeric_opts = False
        if explicit_type not in ("", "bool", "number"):
            raise ValueError(f"Unsupported artifact metric type {explicit_type!r} on '{metric_key}'")
        if explicit_type == "bool":
            if has_numeric_opts:
                raise ValueError(f"Boolean artifact metric '{metric_key}' cannot specify numeric scale/round options.")
            if not _is_allowed_bool_flag_metric(metric_key):
                raise ValueError(
                    f"Physical/non-boolean artifact metric '{metric_key}' cannot declare type='bool'."
                )
        is_bool_metric = (
            _is_allowed_bool_flag_metric(metric_key)
            and not has_numeric_opts
            and explicit_type in ("", "bool")
        )
        raw_v = _nested_get(payload, json_keys)
        if isinstance(raw_v, bool):
            # U3 + V3: NEVER coerce JSON true/false into 1/0 for physical/numeric/scaled metrics!
            if not is_bool_metric:
                raise ValueError(
                    f"Artifact metric '{metric_key}' expects a numeric value, got boolean {raw_v!r}."
                )
            metrics[metric_key] = 1 if raw_v else 0
            exact_bounds[metric_key] = (metrics[metric_key], metrics[metric_key])
        elif isinstance(raw_v, str):
            raise ValueError(f"Artifact metric '{metric_key}' is string {raw_v!r}; use numeric raw fields.")
        else:
            if explicit_type == "bool":
                raise ValueError(
                    f"Boolean artifact metric '{metric_key}' requires JSON true/false, got {type(raw_v).__name__}."
                )
            # T3: Exact rational Fraction product (Decimal * Decimal) BEFORE single floor/ceil/round!
            scaled_frac = _to_exact_art_frac(raw_v, metric_key) * _to_exact_art_frac(scale_raw, f"{metric_key}.scale")
            lo_i = math.floor(scaled_frac)
            hi_i = math.ceil(scaled_frac)
            exact_bounds[metric_key] = (lo_i, hi_i)
            if rmode == "floor":
                metrics[metric_key] = lo_i
            elif rmode == "ceil":
                metrics[metric_key] = hi_i
            else:
                metrics[metric_key] = int(round(scaled_frac))

    art_metrics_list: list[dict[str, Any]] = []
    for k, v in sorted(metrics.items()):
        if k in exact_bounds:
            lo_i, hi_i = exact_bounds[k]
            if lo_i != hi_i:
                art_metrics_list.append({"key": k, "value": lo_i, "hiVal": hi_i})
            else:
                art_metrics_list.append({"key": k, "value": lo_i})
        else:
            art_metrics_list.append({"key": k, "value": v})

    rec = {
        "artifactId": str(spec["artifactId"]),
        "mode": str(spec["mode"]),
        "kind": str(spec.get("kind", "report")),
        "artifactSha256": art_sha,
        "cadHash": cad_hash,
        "metrics": art_metrics_list,
    }
    prov = {
        "artifactId": rec["artifactId"],
        "mode": rec["mode"],
        "path": str(apath),
        "sha256": art_sha,
        "cadHash": cad_hash,
        "metrics": metrics,
        "exactBounds": exact_bounds,
    }
    return rec, prov


def _map_external_status(raw: Any) -> str:
    s = str(raw or "").strip().upper()
    if s == "PASS":
        return "pass"
    if s == "QUALIFIED":
        return "qualified"
    if s == "DIAGNOSTIC":
        return "diagnostic"
    if s == "WARN":
        return "warn"
    if s == "FAIL":
        return "fail"
    if s == "INCONCLUSIVE":
        return "inconclusive"
    return "usageError"


def _strict_str_list_field(obj: dict[str, Any], key: str, *, strict_trimmed: bool = False) -> tuple[bool, list[str]]:
    """P0-4 + N8: require strict JSON list of non-blank strings; reject leading/trailing spaces when `strict_trimmed=True`!"""
    if key not in obj:
        return False, []
    val = obj[key]
    if not isinstance(val, list):
        return False, []
    out: list[str] = []
    for x in val:
        if not isinstance(x, str) or not x.strip():
            return False, []
        if strict_trimmed and x != x.strip():
            return False, []
        out.append(x.strip())
    return True, out


def _extract_external_check_record(
    spec: dict[str, Any],
    *,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Triad 1.0 §3.3: Extract & verify external report CONTENT directly from `triad_envelope.v1` on disk.

    NEVER trusts `ownerTool`, `toolVersion`, or `scope` from `manifest.json`!
    """
    rpath = _resolve_path(spec["reportJsonPath"], base_dir)
    if not rpath.is_file():
        raise FileNotFoundError(f"External check report JSON not found: {rpath}")
    rep_sha = sha256_file(rpath)
    payload = load_strict_json(rpath)
    if not isinstance(payload, dict):
        raise ValueError(f"External check report must be a JSON object: {rpath}")

    env_obj = payload.get("triad_envelope")
    has_valid_envelope = isinstance(env_obj, dict) and env_obj.get("schema") == "triad_envelope.v1"

    top_status_raw = payload.get("status")
    if has_valid_envelope:
        owner_tool = str(env_obj.get("tool") or "").strip().lower()
        tv_raw = env_obj.get("tool_version")
        tool_version = tv_raw.strip() if isinstance(tv_raw, str) else ""
        scope = str(env_obj.get("check_type") or "").strip()
        rev_raw = env_obj.get("revision")
        revision = rev_raw.strip() if isinstance(rev_raw, str) else ""
        env_cad_sha = str(env_obj.get("cad_sha256") or "").strip()
        env_input_sha = str(env_obj.get("input_sha256") or "").strip()
        ok_m, modes_checked = _strict_str_list_field(env_obj, "modes_checked")
        ok_c, checked_items = _strict_str_list_field(env_obj, "checked_items")
        ok_s, skipped_checks = _strict_str_list_field(env_obj, "skipped_checks")
        ok_l, open_limitations = _strict_str_list_field(env_obj, "open_limitations")
        env_status_raw = env_obj.get("status")
        top_norm = str(top_status_raw or "").strip().upper()
        env_norm = str(env_status_raw or "").strip().upper()
        envelope_status_ok = bool(
            top_norm and env_norm and top_norm == env_norm
            and bool(tool_version)
            and ok_m and ok_c and ok_s and ok_l
            and _is_hex64(env_input_sha)
        )
        status = _map_external_status(env_status_raw if envelope_status_ok else "USAGE_ERROR")
    else:
        owner_tool = ""
        tool_version = ""
        scope = ""
        revision = ""
        env_cad_sha = ""
        env_input_sha = ""
        modes_checked = []
        checked_items = []
        skipped_checks = []
        open_limitations = []
        envelope_status_ok = False
        status = _map_external_status(top_status_raw)

    # P0-4 & E1 fix: Input SHA-256 MUST be valid 64-hex in triad_envelope AND match live inputPath!
    # For `ssot_bom`, omitting `inputPath` fails closed so stale SSOT reports cannot bypass live RKD verification.
    in_sha = ""
    ipath_str = ""
    if spec.get("inputPath"):
        ipath = _resolve_path(spec["inputPath"], base_dir)
        if not ipath.is_file():
            raise FileNotFoundError(f"External check input file not found: {ipath}")
        ipath_str = str(ipath)
        live_in_sha = sha256_file(ipath)
        if not _is_hex64(env_input_sha) or env_input_sha.lower() != live_in_sha.lower():
            in_sha = ""
            envelope_status_ok = False
        else:
            in_sha = live_in_sha
    elif scope == "ssot_bom":
        in_sha = ""
        envelope_status_ok = False
    elif _is_hex64(env_input_sha):
        in_sha = env_input_sha

    # CAD SHA-256 verification (provenance manifest + triad_envelope.cad_sha256 cross-check)
    cad_hash = ""
    if spec.get("provenanceManifestPath"):
        ppath = _resolve_path(spec["provenanceManifestPath"], base_dir)
        if ppath.is_file():
            pm = load_strict_json(ppath)
            if str(pm.get("report_sha256", "")) == rep_sha and in_sha and str(pm.get("input_sha256", "")) == in_sha:
                pm_cad = str(pm.get("step_sha256", "")).strip()
                if env_cad_sha and pm_cad and env_cad_sha.lower() != pm_cad.lower():
                    cad_hash = ""
                    envelope_status_ok = False
                else:
                    cad_hash = pm_cad
    elif has_valid_envelope and _is_hex64(env_cad_sha):
        cad_hash = env_cad_sha

    has_agent_assumption = _contains_agent_assumption(payload)

    rec = {
        "checkId": str(spec["checkId"]),
        "ownerTool": owner_tool,
        "toolVersion": tool_version,
        "scope": scope,
        "revision": revision,
        "inputSha256": in_sha,
        "reportSha256": rep_sha,
        "cadHash": cad_hash,
        "modesChecked": modes_checked,
        "checkedItems": checked_items,
        "skippedChecks": skipped_checks,
        "openLimitations": open_limitations,
        "envelopeStatusOk": envelope_status_ok,
        "hasAgentAssumption": has_agent_assumption,
        "status": status,
    }
    prov = {**rec, "reportPath": str(rpath), "inputPath": ipath_str}
    return rec, prov


_REQUIRED_WC_FEM_QUALIFIED_CHECKS = (
    "clearance_penalties_nonnegative",
    "uncertainty_kind_valid",
    "provenance_non_agent_assumption",
    "hash_binding",
    "load_drift_not_contaminated",
    "gci_positive_bound",
    "vv_qualification_declared",
    "analysis_kind_valid",
    "part_pair_declared",
)

_REQUIRED_WC_CAD_CHECKS = (
    "g_cad_min_um",
    "dg_mfg_um",
    "dg_asm_um",
    "part_pair_binding",
)

_WC_FEM_ALLOWED_TOP_KEYS = frozenset({
    "schema",
    "clearance_id",
    "cad_sha256",
    "solver_sha256",
    "mode",
    "group_a",
    "group_b",
    "analysis_kind",
    "dg_thermal_um",
    "dg_mech_um",
    "u_num_um",
    "uncertainty_kind",
    "provenance",
    "status",
    "triad_envelope",
    "source_nsets",
    "unit_system",
})


def _validate_working_clearance_envelope(
    payload: dict[str, Any],
    *,
    expected_schema: str,
    expected_tool: str,
    expected_check_type: str,
    require_pass: bool = False,
    expected_input_sha256: str | None = None,
    expected_mode: str | None = None,
) -> tuple[bool, str]:
    """Hardened validator (P0-4 + Addendum 1.0.1 X1 + N8) for `triad_envelope.v1` inside `working_clearance_{cad,fem}.v1`."""
    if payload.get("schema") != expected_schema:
        return False, ""
    if _contains_agent_assumption(payload):
        return False, ""
    env_obj = payload.get("triad_envelope")
    if not isinstance(env_obj, dict) or env_obj.get("schema") != "triad_envelope.v1":
        return False, ""
    if str(env_obj.get("tool") or "").strip().lower() != expected_tool:
        return False, ""
    tv = env_obj.get("tool_version")
    if not isinstance(tv, str) or not tv.strip() or tv != tv.strip():
        return False, ""
    if str(env_obj.get("check_type") or "").strip() != expected_check_type:
        return False, ""
    top_st = str(payload.get("status") or "").strip().upper()
    env_st = str(env_obj.get("status") or "").strip().upper()
    if not top_st or top_st != env_st:
        return False, top_st
    if require_pass and top_st != "PASS":
        return False, top_st
    # N8: Strict untrimmed strings on modes_checked, checked_items, skipped_checks (blocks " gci_positive_bound "!)
    ok_m, modes_checked = _strict_str_list_field(env_obj, "modes_checked", strict_trimmed=True)
    ok_c, checked_items = _strict_str_list_field(env_obj, "checked_items", strict_trimmed=True)
    ok_s, skipped = _strict_str_list_field(env_obj, "skipped_checks", strict_trimmed=True)
    ok_l, open_limitations = _strict_str_list_field(env_obj, "open_limitations")
    if not (ok_m and ok_c and ok_s and ok_l) or len(skipped) > 0:
        return False, top_st
    if not checked_items:
        return False, top_st
    # N8: Reject top-level blocker fields (`open_limitations`, `load_drift_contaminated`) everywhere!
    if "open_limitations" in payload:
        top_ol = payload.get("open_limitations")
        if not isinstance(top_ol, list) or len(top_ol) > 0:
            return False, top_st
    if payload.get("load_drift_contaminated") is True:
        return False, top_st
    # N8: `triad_envelope.cad_sha256` MUST be a valid non-null 64-hex string matching top-level `cad_sha256`!
    top_cad = str(payload.get("cad_sha256") or "").strip()
    env_cad_raw = env_obj.get("cad_sha256")
    if not isinstance(env_cad_raw, str) or not _is_hex64(env_cad_raw) or not _is_hex64(top_cad):
        return False, top_st
    if env_cad_raw.lower() != top_cad.lower():
        return False, top_st
    # N8: Check revision consistency between top-level and envelope
    env_rev_raw = env_obj.get("revision")
    top_rev_raw = payload.get("revision")
    if env_rev_raw is not None and (not isinstance(env_rev_raw, str) or not env_rev_raw.strip() or env_rev_raw != env_rev_raw.strip()):
        return False, top_st
    if top_rev_raw is not None and (not isinstance(top_rev_raw, str) or not top_rev_raw.strip()):
        return False, top_st
    if env_rev_raw is not None and top_rev_raw is not None and env_rev_raw.strip() != top_rev_raw.strip():
        return False, top_st
    if expected_check_type == "working_clearance_cad":
        # Triad 1.1 §1.1 + R3-07: require concrete disjoint group_a/group_b, `"part_pair_binding"` in checked_items,
        # and consistency between CAD-derived `measurement_source` and `provenance.g_cad_min_um == "measured_cad"`!
        if not set(_REQUIRED_WC_CAD_CHECKS).issubset(set(checked_items)):
            return False, top_st
        cad_ga = _normalize_part_group(payload.get("group_a"), "group_a", allow_empty_on_invalid=True)
        cad_gb = _normalize_part_group(payload.get("group_b"), "group_b", allow_empty_on_invalid=True)
        if not cad_ga or not cad_gb or (set(cad_ga) & set(cad_gb)):
            return False, top_st
        msrc = str(payload.get("measurement_source") or "").strip()
        prov_obj = payload.get("provenance") if isinstance(payload.get("provenance"), dict) else {}
        g_cad_prov = str(prov_obj.get("g_cad_min_um") or "").strip()
        if msrc in _CAD_DERIVED_MEASUREMENT_SOURCES and g_cad_prov != "measured_cad":
            return False, top_st
    if expected_check_type == "working_clearance_fem" and top_st == "QUALIFIED":
        # N8 + Triad 1.1 §1.2: Strict top-level key allowlist for QUALIFIED working_clearance_fem.v1
        if any(k not in _WC_FEM_ALLOWED_TOP_KEYS for k in payload):
            return False, top_st
        # Exact 9 unique canonical checked_items (no extras, no duplicates, no whitespace!)
        if (
            len(checked_items) != len(_REQUIRED_WC_FEM_QUALIFIED_CHECKS)
            or len(set(checked_items)) != len(_REQUIRED_WC_FEM_QUALIFIED_CHECKS)
            or set(checked_items) != set(_REQUIRED_WC_FEM_QUALIFIED_CHECKS)
        ):
            return False, top_st
        # N8: QUALIFIED working_clearance_fem requires explicit non-null revision in triad_envelope!
        if not isinstance(env_rev_raw, str) or not env_rev_raw.strip():
            return False, top_st
        # Addendum 1.0.1 §9.1 (X1): ANY non-empty blocker / open_limitations blocks QUALIFIED!
        if len(open_limitations) > 0:
            return False, top_st
        u_kind = str(payload.get("uncertainty_kind") or "").strip()
        u_val = payload.get("u_num_um")
        if u_kind == "gci_bound" and (isinstance(u_val, bool) or not isinstance(u_val, int) or u_val <= 0):
            return False, top_st
        # Triad 1.1 §§1.2–2.1 + E9 + F2/F3: validate group_a, group_b, canonical snake_case analysis_kind,
        # optional unit_system, and strict source_nsets!
        fem_ga = _normalize_part_group(payload.get("group_a"), "group_a", allow_empty_on_invalid=True)
        fem_gb = _normalize_part_group(payload.get("group_b"), "group_b", allow_empty_on_invalid=True)
        if not fem_ga or not fem_gb or (set(fem_ga) & set(fem_gb)):
            return False, top_st
        ak_raw = payload.get("analysis_kind")
        if not isinstance(ak_raw, str) or ak_raw != ak_raw.strip() or ak_raw not in CANONICAL_JSON_ANALYSIS_KINDS:
            return False, top_st
        if "unit_system" in payload:
            us_raw = payload.get("unit_system")
            if not isinstance(us_raw, str) or not us_raw.strip() or us_raw != us_raw.strip():
                return False, top_st
            try:
                normalize_unit_system(us_raw)
            except ValueError:
                return False, top_st
        if "source_nsets" in payload:
            sn = payload.get("source_nsets")
            if not isinstance(sn, dict) or frozenset(sn.keys()) not in _SOURCE_NSETS_KEY_SETS:
                return False, top_st
            for sk, sv in sn.items():
                if not _is_ascii_visible_token(sv):
                    return False, top_st
            if sn["nset_a"].upper() == sn["nset_b"].upper():
                return False, top_st
            if sn["method"] not in _SOURCE_NSETS_METHODS:
                return False, top_st
            # Q1 + R3-12 parity with FEMis @ 0401d91: `directional` REQUIRES canonical `direction`
            # (`±x/±y/±z` or unit normal `nx,ny,nz`); other methods FORBID `direction`.
            if sn["method"] == "directional":
                if "direction" not in sn or not _is_valid_canonical_direction(sn["direction"]):
                    return False, top_st
            elif "direction" in sn:
                return False, top_st
    env_in_sha = str(env_obj.get("input_sha256") or "").strip()
    if not _is_hex64(env_in_sha):
        return False, top_st
    if expected_input_sha256 and env_in_sha.lower() != expected_input_sha256.lower():
        return False, top_st
    if expected_mode and (not modes_checked or expected_mode not in modes_checked):
        return False, top_st
    return True, top_st


def _extract_working_clearance_record(
    spec: dict[str, Any],
    *,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Extract cross-disciplinary `working_clearance.v1` from MechDfX CAD + FEMis FEM reports."""
    allowed_keys = {"clearanceId", "cadReportPath", "femReportPath"}
    extra = sorted(k for k in spec if k not in allowed_keys)
    if extra:
        raise ValueError(
            f"Forbidden override field(s) {extra} in manifest workingClearances[{spec.get('clearanceId')}]. "
            "Manifest may only specify `clearanceId`, `cadReportPath`, and `femReportPath`."
        )

    cid = str(spec["clearanceId"])
    cad_path = _resolve_path(spec["cadReportPath"], base_dir)
    fem_path = _resolve_path(spec["femReportPath"], base_dir)
    if not cad_path.is_file():
        raise FileNotFoundError(f"Working clearance CAD report not found: {cad_path}")
    if not fem_path.is_file():
        raise FileNotFoundError(f"Working clearance FEM report not found: {fem_path}")

    cad_rep_sha = sha256_file(cad_path)
    fem_rep_sha = sha256_file(fem_path)
    cad_raw = load_strict_json(cad_path)
    fem_raw = load_strict_json(fem_path)
    if not isinstance(cad_raw, dict) or not isinstance(fem_raw, dict):
        raise ValueError(f"Working clearance reports for '{cid}' must be JSON objects.")

    cad_env_ok, _ = _validate_working_clearance_envelope(
        cad_raw,
        expected_schema="working_clearance_cad.v1",
        expected_tool="mechdfx",
        expected_check_type="working_clearance_cad",
        require_pass=True,
    )
    fem_env_ok, fem_status = _validate_working_clearance_envelope(
        fem_raw,
        expected_schema="working_clearance_fem.v1",
        expected_tool="femis",
        expected_check_type="working_clearance_fem",
        require_pass=False,
        expected_input_sha256=str(fem_raw.get("solver_sha256") or "").strip() or None,
        expected_mode=str(fem_raw.get("mode") or "").strip() or None,
    )

    def _map_prov(prov_dict: Any, key: str) -> str:
        if not isinstance(prov_dict, dict):
            return "agentAssumption"
        raw_p = str(prov_dict.get(key) or "").strip()
        return PROVENANCE_KIND_MAP.get(raw_p, "agentAssumption")

    cad_prov_map = cad_raw.get("provenance")
    fem_prov_map = fem_raw.get("provenance")
    u_kind_raw = str(fem_raw.get("uncertainty_kind") or "").strip()
    if u_kind_raw not in UNCERTAINTY_KIND_MAP:
        raise ValueError(
            f"Invalid uncertainty_kind {u_kind_raw!r} in working clearance FEM report {fem_path}"
        )

    cad_env = cad_raw.get("triad_envelope") if isinstance(cad_raw.get("triad_envelope"), dict) else {}
    fem_env = fem_raw.get("triad_envelope") if isinstance(fem_raw.get("triad_envelope"), dict) else {}
    cad_rev_raw = cad_env.get("revision") if isinstance(cad_env.get("revision"), str) else cad_raw.get("revision")
    fem_rev_raw = fem_env.get("revision") if isinstance(fem_env.get("revision"), str) else fem_raw.get("revision")
    cad_rev = cad_rev_raw.strip() if isinstance(cad_rev_raw, str) else ""
    fem_rev = fem_rev_raw.strip() if isinstance(fem_rev_raw, str) else ""

    cad_ga = _normalize_part_group(cad_raw.get("group_a"), f"{cad_path.name}.group_a", allow_empty_on_invalid=True)
    cad_gb = _normalize_part_group(cad_raw.get("group_b"), f"{cad_path.name}.group_b", allow_empty_on_invalid=True)
    fem_ga = _normalize_part_group(fem_raw.get("group_a"), f"{fem_path.name}.group_a", allow_empty_on_invalid=True)
    fem_gb = _normalize_part_group(fem_raw.get("group_b"), f"{fem_path.name}.group_b", allow_empty_on_invalid=True)
    fem_ak_raw = fem_raw.get("analysis_kind")
    if isinstance(fem_ak_raw, str) and fem_ak_raw == fem_ak_raw.strip() and fem_ak_raw in CANONICAL_JSON_ANALYSIS_KINDS:
        fem_ak = CANONICAL_JSON_ANALYSIS_KINDS[fem_ak_raw]
    else:
        fem_ak = "unknown"
        fem_env_ok = False
    fem_unit_sys_norm: str | None = None
    if "unit_system" in fem_raw:
        us_raw = fem_raw.get("unit_system")
        if isinstance(us_raw, str) and us_raw.strip() and us_raw == us_raw.strip():
            try:
                fem_unit_sys_norm = normalize_unit_system(us_raw)
            except ValueError:
                fem_env_ok = False
        else:
            fem_env_ok = False

    cad_rec = {
        "clearanceId": str(cad_raw.get("clearance_id") or ""),
        "cadSha256": str(cad_raw.get("cad_sha256") or "").strip(),
        "reportSha256": cad_rep_sha,
        "revision": cad_rev,
        "groupA": cad_ga,
        "groupB": cad_gb,
        "gCadMinUm": _strict_int(cad_raw["g_cad_min_um"], f"{cad_path.name}.g_cad_min_um"),
        "dgMfgUm": _strict_int(cad_raw["dg_mfg_um"], f"{cad_path.name}.dg_mfg_um"),
        "dgAsmUm": _strict_int(cad_raw["dg_asm_um"], f"{cad_path.name}.dg_asm_um"),
        "provGCad": _map_prov(cad_prov_map, "g_cad_min_um"),
        "provDgMfg": _map_prov(cad_prov_map, "dg_mfg_um"),
        "provDgAsm": _map_prov(cad_prov_map, "dg_asm_um"),
        "envelopeValid": cad_env_ok,
    }
    # R3-12: Preserve raw `source_nsets` strings without silent stripping or prefix normalization!
    sn_raw = fem_raw.get("source_nsets") if isinstance(fem_raw.get("source_nsets"), dict) else {}
    sn_a = sn_raw.get("nset_a") if isinstance(sn_raw.get("nset_a"), str) else ""
    sn_b = sn_raw.get("nset_b") if isinstance(sn_raw.get("nset_b"), str) else ""
    sn_method = sn_raw.get("method") if isinstance(sn_raw.get("method"), str) else ""
    sn_dir = sn_raw.get("direction") if isinstance(sn_raw.get("direction"), str) else ""

    fem_rec = {
        "clearanceId": str(fem_raw.get("clearance_id") or ""),
        "cadSha256": str(fem_raw.get("cad_sha256") or "").strip(),
        "solverSha256": str(fem_raw.get("solver_sha256") or "").strip(),
        "reportSha256": fem_rep_sha,
        "revision": fem_rev,
        "mode": str(fem_raw.get("mode") or ""),
        "groupA": fem_ga,
        "groupB": fem_gb,
        "analysisKind": fem_ak,
        "sourceNsetA": sn_a,
        "sourceNsetB": sn_b,
        "sourceMethod": sn_method,
        "sourceDirection": sn_dir,
        "liveDgVerified": False,
        "liveDgUm": 0,
        "dgThermalUm": _strict_int(fem_raw["dg_thermal_um"], f"{fem_path.name}.dg_thermal_um"),
        "dgMechUm": _strict_int(fem_raw["dg_mech_um"], f"{fem_path.name}.dg_mech_um"),
        "uNumUm": _strict_int(fem_raw["u_num_um"], f"{fem_path.name}.u_num_um"),
        "uncertaintyKind": UNCERTAINTY_KIND_MAP[u_kind_raw],
        "provDgThermal": _map_prov(fem_prov_map, "dg_thermal_um"),
        "provDgMech": _map_prov(fem_prov_map, "dg_mech_um"),
        "provUNum": _map_prov(fem_prov_map, "u_num_um"),
        "femQualified": fem_status == "QUALIFIED",
        "envelopeValid": fem_env_ok,
    }
    rec = {
        "clearanceId": cid,
        "cad": cad_rec,
        "fem": fem_rec,
    }
    nom_um = (
        cad_rec["gCadMinUm"]
        - cad_rec["dgMfgUm"]
        - cad_rec["dgAsmUm"]
        - fem_rec["dgThermalUm"]
        - fem_rec["dgMechUm"]
    )
    prov = {
        "clearanceId": cid,
        "cadReportPath": str(cad_path),
        "femReportPath": str(fem_path),
        "mode": fem_rec["mode"],
        "g_work_nom_um": nom_um,
        "g_work_min_um": nom_um - fem_rec["uNumUm"],
        "g_work_max_um": nom_um + fem_rec["uNumUm"],
        "uncertaintyKind": fem_rec["uncertaintyKind"],
        "femQualified": fem_rec["femQualified"],
        "cadEnvelopeValid": cad_env_ok,
        "femEnvelopeValid": fem_env_ok,
        "femUnitSystem": fem_unit_sys_norm,
    }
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
    """Run hardened v4.3 / Triad 1.0 audit over separated frozen `charter.json` and `manifest.json`."""
    # P1 fix: delete any stale green certificate immediately before extraction can raise!
    if out_cert is not None:
        out_cert.unlink(missing_ok=True)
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

    validated_triad_reqs = [
        validate_triad_requirement(r, idx=i)
        for i, r in enumerate(raw_charter.get("triadRequirements", []))
    ]
    validate_triad_charter_alignment(validated_triad_reqs, list(raw_charter.get("requirements", [])))
    _validate_charter_artifact_policies(raw_charter, validated_triad_reqs)
    assert_no_unconfirmed_requirement_provenance(raw_charter)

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
        "triadRequirements": validated_triad_reqs,
    }

    base_dir = mpath.parent
    geom_cfg = raw_manifest["geometry"]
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

    # W1 + W2: Populate exact `[lo, hi]` integer enclosures for ALL OCCT CAD metrics & submodel part volumes!
    cad_bounds_map: dict[str, tuple[int, int]] = {}
    raw_occt_bounds = step_report.get("occt_metric_bounds")
    if isinstance(raw_occt_bounds, dict) and raw_occt_bounds:
        for k, pair in raw_occt_bounds.items():
            cad_bounds_map[str(k)] = (int(pair[0]), int(pair[1]))
    else:
        for k, v in step_report.get("occt_metrics", {}).items():
            iv = int(v)
            cad_bounds_map[str(k)] = (iv, iv)

    part_vols = step_report.get("part_volumes_mm3", {})
    part_vol_mm3_bounds = step_report.get("part_volumes_mm3_bounds") or {}
    part_vol_milli_bounds = step_report.get("part_volumes_milli_mm3_bounds") or {}
    referenced_parts: set[str] = set()
    for req in charter["requirements"]:
        if req.get("type") == "submodelMassParity":
            for pm in req.get("parts", []):
                pname = str(pm["partName"])
                if pname != "*":
                    referenced_parts.add(pname)
        elif req.get("type") == "workingClearance":
            for gk in ("expectedGroupA", "expectedGroupB"):
                glist = req.get(gk)
                if isinstance(glist, list):
                    for pname in glist:
                        if isinstance(pname, str) and pname.strip():
                            referenced_parts.add(pname.strip())
        elif req.get("type") in ("cadLowerBound", "cadUpperBound"):
            m_req = str(req.get("metric") or "")
            if m_req.startswith("part_vol_mm3:"):
                pname = m_req[len("part_vol_mm3:"):].strip()
                if pname:
                    referenced_parts.add(pname)
            elif m_req.startswith("part_vol_milli_mm3:"):
                pname = m_req[len("part_vol_milli_mm3:"):].strip()
                if pname:
                    referenced_parts.add(pname)
    for pname in sorted(referenced_parts):
        if pname in part_vol_mm3_bounds:
            lo_v, hi_v = part_vol_mm3_bounds[pname]
            cad_bounds_map[f"part_vol_mm3:{pname}"] = (int(lo_v), int(hi_v))
        elif pname in part_vols:
            iv = int(round(float(part_vols[pname])))
            cad_bounds_map[f"part_vol_mm3:{pname}"] = (iv, iv)
        if pname in part_vol_milli_bounds:
            lo_m, hi_m = part_vol_milli_bounds[pname]
            cad_bounds_map[f"part_vol_milli_mm3:{pname}"] = (int(lo_m), int(hi_m))

    cad_measurements_list: list[dict[str, Any]] = []
    for k, (lo_i, hi_i) in sorted(cad_bounds_map.items()):
        if lo_i != hi_i:
            cad_measurements_list.append({"key": k, "value": lo_i, "hiVal": hi_i})
        else:
            cad_measurements_list.append({"key": k, "value": lo_i})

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
        "measurements": cad_measurements_list,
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

    wcs, wc_prov = [], []
    run_by_id = {str(r["runId"]): r for r in runs}
    run_prov_by_id = {str(rp["runId"]): rp for rp in run_prov}
    wc_bound_reqs: dict[str, list[dict[str, Any]]] = {}
    for req in charter["requirements"]:
        if req.get("type") == "workingClearance" and req.get("clearanceId"):
            wc_bound_reqs.setdefault(str(req["clearanceId"]), []).append(req)

    for wc_spec in raw_manifest.get("workingClearances", []):
        rec, prov = _extract_working_clearance_record(wc_spec, base_dir=base_dir)
        cad_sub = rec["cad"]
        fem_sub = rec["fem"]
        # E1 + Q6 + R3-07 (P0): Whenever a live STEP and concrete `(groupA, groupB)` exist, ALWAYS run
        # independent 3D B-Rep OCCT re-measurement (no disk cache!) regardless of `provenance.g_cad_min_um`!
        if (
            cad_sub.get("envelopeValid") is True
            and cad_sub.get("cadSha256", "").lower() == step_report["sha256"].lower()
            and cad_sub.get("groupA")
            and cad_sub.get("groupB")
        ):
            live_clr = extract_step_group_clearance_um(
                step_file,
                cad_sub["groupA"],
                cad_sub["groupB"],
                vol_tol_mm3=vol_tol_mm3,
                cache_dir=None,
            )
            prov["liveOcctClearanceCheck"] = live_clr
            if (
                live_clr.get("ok") is not True
                or (live_clr.get("collision") is True and cad_sub["gCadMinUm"] > 0)
                or cad_sub["gCadMinUm"] > int(live_clr["min_dist_um_floor"])
            ):
                cad_sub["envelopeValid"] = False
                prov["cadEnvelopeValid"] = False
        # E2 + F3 + Q1 + Q7 + R3-06 + R3-09 + R3-12 (P0):
        # Obligatory live closure re-extraction is dictated strictly by the frozen Charter binding (`solverRunId`),
        # NEVER disabled by changing `provenance` labels in the FEM JSON report!
        cid_k = str(rec["clearanceId"])
        fem_us = prov.get("femUnitSystem")
        for req in wc_bound_reqs.get(cid_k, []):
            srid = str(req.get("solverRunId") or "")
            if not srid:
                fem_sub["envelopeValid"] = False
                fem_sub["liveDgVerified"] = False
                prov["femEnvelopeValid"] = False
                prov["femLiveClosureError"] = "missing_charter_solverRunId"
                continue
            br = run_by_id.get(srid)
            brp = run_prov_by_id.get(srid)
            if br is None or brp is None:
                continue
            if not brp.get("from_raw_bundle") or not brp.get("has_explicit_step_header"):
                fem_sub["envelopeValid"] = False
                prov["femEnvelopeValid"] = False
                prov["femRunBindingError"] = f"bound_run_not_raw_explicit_bundle({srid})"
            if fem_us is not None and fem_us != br["unitSystem"]:
                fem_sub["envelopeValid"] = False
                prov["femEnvelopeValid"] = False
                prov["femUnitMismatch"] = f"fem={fem_us},run={br['unitSystem']}"
            exp_na = req.get("nsetA") if isinstance(req.get("nsetA"), str) else ""
            exp_nb = req.get("nsetB") if isinstance(req.get("nsetB"), str) else ""
            exp_cm = req.get("closureMode") if isinstance(req.get("closureMode"), str) else ""
            exp_dir = req.get("direction") if isinstance(req.get("direction"), str) else ""
            orient_valid = (
                _is_ascii_visible_token(exp_na)
                and _is_ascii_visible_token(exp_nb)
                and exp_na.upper() != exp_nb.upper()
                and exp_cm in _SOURCE_NSETS_METHODS
                and (
                    (_is_valid_canonical_direction(exp_dir) if exp_cm == "directional" else exp_dir == "")
                )
            )
            if not orient_valid:
                fem_sub["envelopeValid"] = False
                fem_sub["liveDgVerified"] = False
                prov["femEnvelopeValid"] = False
                prov["femLiveClosureError"] = "invalid_or_missing_charter_nset_orientation"
            else:
                try:
                    _, live_ceil_um, live_ln = extract_solver_clearance_closure_strict(
                        Path(brp["path"]),
                        solver=str(br["solver"]),
                        nset_a=exp_na,
                        nset_b=exp_nb,
                        length_to_um=UNIT_SCALES[br["unitSystem"]]["length_to_um"],
                        closure_mode=exp_cm,
                        direction=exp_dir or None,
                    )
                    fem_sub["liveDgUm"] = max(int(fem_sub.get("liveDgUm", 0)), int(live_ceil_um))
                    fem_sub["liveDgVerified"] = True
                    prov["liveDgUm"] = fem_sub["liveDgUm"]
                    prov["liveDgVerified"] = True
                    prov["liveDgLine"] = live_ln
                    if int(fem_sub["dgThermalUm"]) + int(fem_sub["dgMechUm"]) < int(fem_sub["liveDgUm"]):
                        fem_sub["envelopeValid"] = False
                        prov["femEnvelopeValid"] = False
                        prov["femLiveClosureError"] = (
                            f"claimed_dg_below_live({fem_sub['dgThermalUm']}+{fem_sub['dgMechUm']}<{fem_sub['liveDgUm']})"
                        )
                except ValueError as exc:
                    fem_sub["envelopeValid"] = False
                    fem_sub["liveDgVerified"] = False
                    prov["femEnvelopeValid"] = False
                    prov["femLiveClosureError"] = str(exc)
        wcs.append(rec)
        wc_prov.append(prov)

    evidence_pkg: dict[str, Any] = {
        "revision": str(raw_manifest.get("revision", mpath.stem)),
        "cad": cad_evidence,
        "runs": runs,
        "gci": gcis,
        "rkdPackages": rkd_pkgs,
        "artifacts": artifacts,
        "externalChecks": ext_checks,
        "workingClearances": wcs,
    }

    if out_evidence is not None:
        out_evidence.parent.mkdir(parents=True, exist_ok=True)
        out_evidence.write_text(
            json.dumps(
                {
                    "charter": charter,
                    "charter_sha256": charter_sha,
                    "evidence_sha256": canonical_evidence_sha256(evidence_pkg),
                    "evidence": evidence_pkg,
                },
                indent=2,
                ensure_ascii=False,
                default=_json_decimal_default,
            ) + "\n",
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
        "workingClearances": wc_prov,
    }
    return report
