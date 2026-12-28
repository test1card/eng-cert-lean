#!/usr/bin/env python3
"""Raw-table RKD / ESKD SSOT extractor feeding `EngCert.Core.RkdSsot` (v4.3 / Triad 1.0).

Hardened against all Astra Red-Team findings:
  - Uses exact `Decimal` float parsing (`parse_float=Decimal`) so lexically fractional
    modeled quantities like `1.00000000000000001` are NEVER truncated to `1`!
  - Strict string typing for `uom` and `notes` (rejects `uom=false` -> never coerces via `str(False)`!).
  - Emits exact `arJustification` string into Lean 4 kernel (`RkdSsot.lean` verifies non-empty
    justification or positive mass directly in-kernel, with micro-gram zero-truncation rollup!).
  - Blocks any `agent_assumption` provenance anywhere in `ssot_package.json` fail-closed.
  - Resolves `document_header.designation` / `doc_id` / `document_id` identically to MechDfX
    (fail-closed on conflict).
"""
from __future__ import annotations

import json
import math
import re
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from fractions import Fraction
from pathlib import Path
from typing import Any

from engcert.step_extractor import sha256_file

_STD_RE = re.compile(
    r"\b(?:ГОСТ\s*Р?\s*\d+(?:\.\d+)*-\d{2,4}|DIN\s*\d+(?:-\d+)?|ISO\s*\d+(?:-\d+)?|ASME\s+[A-Z0-9.-]+)\b",
    re.IGNORECASE,
)

_CAD_STATUS_MAP: dict[str, str] = {
    "modeled": "modeled",
    "reference": "reference",
    "consumable": "consumable",
    "bulk_consumable": "consumable",
    "unmodeled_discrete": "consumable",
}

_FLEXIBLE_QTY_RAW_STATUSES = {"consumable", "bulk_consumable", "reference"}


_QUALIFIED_PROVENANCES = {
    "measured_cad", "extracted_drawing", "catalog_datasheet",
    "computed_solver", "confirmed_engineer",
}


def _subtree_has_unqualified_provenance(obj: Any) -> bool:
    """Pass-2 P1 fix: reject BOTH `agent_assumption` AND any unknown provenance string inside provenance blocks!"""
    if isinstance(obj, str):
        return obj.strip().lower() not in _QUALIFIED_PROVENANCES
    if isinstance(obj, dict):
        return any(_subtree_has_unqualified_provenance(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_subtree_has_unqualified_provenance(v) for v in obj)
    return True


def _contains_unqualified_provenance(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("provenance", "parameter_provenance", "source_provenance"):
                if _subtree_has_unqualified_provenance(v):
                    return True
            if _contains_unqualified_provenance(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_unqualified_provenance(item):
                return True
    return False


def _resolve_document_designation(header: Any) -> str:
    """Resolve `designation` / `doc_id` / `document_id`; fail closed if conflicting."""
    if not isinstance(header, dict):
        return ""
    found: dict[str, str] = {}
    for key in ("designation", "doc_id", "document_id"):
        raw = header.get(key)
        if raw is not None:
            if not isinstance(raw, str):
                raise ValueError(f"document_header.{key} must be a string, got {raw!r}")
            if raw.strip():
                found[key] = raw.strip()
    unique_vals = set(found.values())
    if len(unique_vals) > 1:
        raise ValueError(f"Conflicting document identifiers in document_header: {found}")
    return next(iter(unique_vals), "")


def _to_decimal(raw: Any, *, field: str) -> Decimal:
    if isinstance(raw, bool):
        raise ValueError(f"Boolean forbidden for {field}: {raw!r}")
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            raise ValueError(f"Non-finite decimal for {field}: {raw!r}")
        return raw
    if isinstance(raw, int):
        return Decimal(raw)
    if isinstance(raw, float):
        if not math.isfinite(raw):
            raise ValueError(f"Non-finite float for {field}: {raw!r}")
        return Decimal(str(raw))
    raise ValueError(f"Expected numeric value for {field}, got {raw!r}")


def _to_mg(kg: Any, *, field: str = "mass", allow_none_zero: bool = False) -> int:
    if kg is None and allow_none_zero:
        return 0
    dec = _to_decimal(kg, field=field)
    if dec < 0:
        raise ValueError(f"Negative numeric {field}: {kg!r}")
    mg = int((dec * Decimal(1_000_000)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if dec > 0 and mg == 0:
        # Pass-2 P0-10 fix: sub-milligram positive per-unit mass MUST NOT truncate to 0 mg!
        raise ValueError(f"Non-zero sub-milligram {field}={kg!r} would truncate to 0 mg")
    return mg


def _strict_discrete_qty(raw: Any, *, part: str) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"Boolean qty forbidden for part {part!r}: {raw!r}")
    if isinstance(raw, int):
        if raw < 1:
            raise ValueError(f"Modeled/discrete qty must be >= 1 for part {part!r}: {raw!r}")
        return raw
    if isinstance(raw, (Decimal, float)):
        dec = _to_decimal(raw, field=f"qty[{part}]")
        if dec >= 1 and dec == dec.to_integral_value():
            return int(dec)
        raise ValueError(f"Non-integer qty {raw!r} forbidden for modeled/discrete part {part!r}")
    raise ValueError(f"Non-numeric qty {raw!r} forbidden for modeled/discrete part {part!r}")


def _strict_optional_text(raw: Any, *, field: str) -> str:
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"Expected string or null for {field}, got {type(raw).__name__} ({raw!r})")
    return raw.strip()


def _qty_to_milli_half_up(dec: Decimal, *, raw: Any, part: str, kind: str) -> int:
    """Exact Fraction ROUND_HALF_UP conversion to milli-units (Addendum 1.0.1 §9.3, X5).

    `1.0005 -> 1001`, `0.0005 -> 1`; strictly positive `0 < qty < 0.0005` that would round
    to `0 milli` fails closed with ValueError!
    """
    if abs(dec.adjusted()) > 100:
        raise ValueError(f"Out-of-range fractional {kind} qty {raw!r} for part {part!r}")
    scaled = Fraction(dec) * 1000
    milli = (2 * scaled.numerator + scaled.denominator) // (2 * scaled.denominator)
    if milli <= 0:
        raise ValueError(f"Fractional {kind} qty {raw!r} rounds to 0 milli-units for part {part!r}")
    return milli


def _parse_bom_qty(
    raw: Any,
    *,
    part: str,
    raw_cad_status: str,
    uom: Any = None,
    notes: Any = None,
) -> tuple[int, str, str]:
    """Return `(qty_nat, qty_kind, ar_justification)` enforcing Triad 1.0 §4.2 & Addendum 1.0.1 §9.3."""
    allow_flex = raw_cad_status in _FLEXIBLE_QTY_RAW_STATUSES
    if isinstance(raw, bool):
        raise ValueError(f"Boolean qty forbidden for part {part!r}: {raw!r}")

    uom_txt = _strict_optional_text(uom, field=f"bom_items[{part}].uom")
    notes_txt = _strict_optional_text(notes, field=f"bom_items[{part}].notes")

    if isinstance(raw, str):
        tok = raw.strip().upper()
        if tok == "AR":
            if not allow_flex:
                raise ValueError(f"Qty 'AR' forbidden for cad_status={raw_cad_status!r} part {part!r}")
            just_parts = []
            if uom_txt:
                just_parts.append(f"uom={uom_txt}")
            if notes_txt:
                just_parts.append(f"notes={notes_txt}")
            return 0, "asRequired", "; ".join(just_parts)
        raise ValueError(f"Non-numeric qty {raw!r} for part {part!r} (only 'AR' allowed for consumables/reference)")

    if isinstance(raw, int):
        if raw < 1:
            raise ValueError(f"Non-positive qty forbidden for part {part!r}: {raw!r}")
        return raw, "discrete", ""

    if isinstance(raw, (Decimal, float)):
        dec = _to_decimal(raw, field=f"bom_items[{part}].qty")
        if dec <= 0:
            raise ValueError(f"Invalid non-positive qty {raw!r} for part {part!r}")
        if dec == dec.to_integral_value():
            return int(dec), "discrete", ""
        if not allow_flex:
            raise ValueError(f"Fractional qty {raw!r} forbidden for cad_status={raw_cad_status!r} part {part!r}")
        milli = _qty_to_milli_half_up(dec, raw=raw, part=part, kind="BOM")
        return milli, "continuousMilli", ""

    raise ValueError(f"Unsupported qty {raw!r} for part {part!r}")


def _parse_callout_qty(raw: Any, *, part: str) -> tuple[int, str]:
    """Parse drawing callout qty into `(qty_nat, qty_kind)` with exact Fraction ROUND_HALF_UP (X5)."""
    if isinstance(raw, bool):
        raise ValueError(f"Boolean callout qty forbidden for part {part!r}: {raw!r}")
    if isinstance(raw, str):
        if raw.strip().upper() == "AR":
            return 0, "asRequired"
        raise ValueError(f"Non-numeric callout qty {raw!r} for part {part!r}")
    if isinstance(raw, int):
        if raw < 1:
            raise ValueError(f"Non-positive callout qty forbidden for part {part!r}: {raw!r}")
        return raw, "discrete"
    if isinstance(raw, (Decimal, float)):
        dec = _to_decimal(raw, field=f"drawing_callouts[{part}].qty")
        if dec <= 0:
            raise ValueError(f"Invalid non-positive callout qty {raw!r} for part {part!r}")
        if dec == dec.to_integral_value():
            return int(dec), "discrete"
        milli = _qty_to_milli_half_up(dec, raw=raw, part=part, kind="callout")
        return milli, "continuousMilli"
    raise ValueError(f"Unsupported callout qty {raw!r} for part {part!r}")


def _map_cad_status(raw: Any, *, part: str) -> tuple[str, str]:
    key = str(raw).strip().lower()
    if key not in _CAD_STATUS_MAP:
        raise ValueError(
            f"Unknown cad_status {raw!r} for part {part!r}; expected one of {sorted(_CAD_STATUS_MAP)}"
        )
    return key, _CAD_STATUS_MAP[key]


def extract_rkd_package(
    spec: dict[str, Any],
    *,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw_path = Path(spec["ssotPackagePath"])
    pkg_path = raw_path if raw_path.is_absolute() else (base_dir / raw_path).resolve()
    if not pkg_path.is_file():
        raise FileNotFoundError(f"RKD SSOT package not found: {pkg_path}")

    pkg_sha = sha256_file(pkg_path)

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key {k!r} in {pkg_path}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-finite JSON constant {tok!r} forbidden in {pkg_path}")

    def _parse_dec(tok: str) -> Decimal:
        try:
            d = Decimal(tok)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid JSON number {tok!r} in {pkg_path}") from exc
        if not d.is_finite():
            raise ValueError(f"Non-finite JSON number {tok!r} in {pkg_path}")
        return d

    data = json.loads(
        pkg_path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_dup_pairs,
        parse_constant=_reject_const,
        parse_float=_parse_dec,
    )

    doc_hdr = data.get("document_header") or {}
    doc_designation = _resolve_document_designation(doc_hdr)
    doc_revision = ""
    if isinstance(doc_hdr, dict) and isinstance(doc_hdr.get("revision"), str):
        doc_revision = doc_hdr["revision"].strip()
    has_unqualified_prov = _contains_unqualified_provenance(data)
    bad_pkg_status = False
    for st_val in (
        data.get("status"),
        (data.get("triad_envelope") or {}).get("status") if isinstance(data.get("triad_envelope"), dict) else None,
    ):
        if st_val is not None and str(st_val).strip().upper() not in ("PASS", "QUALIFIED"):
            bad_pkg_status = True

    # 1. Re-hash EVERY declared source artifact on disk (missing -> "", NEVER "FILE_MISSING"!)
    src_map = data.get("source_artifacts", {})
    source_digests = []
    embedded_cad_sha = ""
    for key, info in sorted(src_map.items()):
        ap = Path(info["path"])
        if not ap.is_absolute():
            ap = (pkg_path.parent / ap).resolve()
        expected = str(info.get("sha256", ""))
        actual = sha256_file(ap) if ap.is_file() else ""
        source_digests.append(
            {
                "artifactKey": str(key),
                "expectedSha256": expected,
                "actualSha256": actual,
            }
        )
        if key == "cad_step":
            embedded_cad_sha = expected

    # Fail closed if any unqualified provenance (`agent_assumption` / unknown) or non-PASS/QUALIFIED status appears!
    if has_unqualified_prov or bad_pkg_status:
        embedded_cad_sha = ""

    # 2. Canonical ordering for O(n * L) Lean verification
    cad_sorted = sorted(data.get("cad_parts", []), key=lambda r: str(r["part_number"]))
    bom_sorted = sorted(data.get("bom_items", []), key=lambda r: str(r["part_number"]))

    raw_callouts = list(data.get("drawing_callouts", []))
    call_by_balloon: dict[str, list[dict[str, Any]]] = {}
    for c in raw_callouts:
        call_by_balloon.setdefault(str(c["balloon"]), []).append(c)

    aligned_callouts: list[dict[str, Any]] = []
    for b in bom_sorted:
        bal = str(b["balloon"])
        if bal in call_by_balloon and call_by_balloon[bal]:
            aligned_callouts.append(call_by_balloon[bal].pop(0))
    for bal in sorted(call_by_balloon):
        aligned_callouts.extend(call_by_balloon[bal])

    sch_sorted = sorted(data.get("schematic_designators", []), key=lambda r: str(r["designator"]))
    bdes_sorted = sorted(data.get("bom_designators", []), key=lambda r: str(r["designator"]))

    # 3. Always take the UNION of top-level `cited_standards` AND every `bom_items[].standard_ref`!
    std_set: set[str] = {str(s).strip() for s in data.get("cited_standards", []) if str(s).strip()}
    for r in bom_sorted:
        sr = r.get("standard_ref")
        if sr is not None and str(sr).strip():
            std_set.add(str(sr).strip())
    if spec.get("scanStandardsInHeader"):
        hdr_text = json.dumps(data.get("document_header", {}), ensure_ascii=False, default=str)
        std_set.update(_STD_RE.findall(hdr_text))
    cited_standards = sorted(std_set)

    missing_mass_items: list[str] = []

    bom_rows = []
    for r in bom_sorted:
        pn = str(r["part_number"])
        raw_st, mapped_st = _map_cad_status(r.get("cad_status", "modeled"), part=pn)
        qty_val, qty_kind, ar_just = _parse_bom_qty(
            r["qty"],
            part=pn,
            raw_cad_status=raw_st,
            uom=r.get("uom"),
            notes=r.get("notes"),
        )
        raw_mass = r.get("mass_each_kg")
        if raw_mass is None:
            mass_mg = 0
            if qty_kind != "asRequired" and raw_st != "reference":
                missing_mass_items.append(f"bom_items:{pn}")
        else:
            mass_mg = _to_mg(
                raw_mass,
                field=f"bom_items[{pn}].mass_each_kg",
                allow_none_zero=False,
            )
        bom_rows.append(
            {
                "partNumber": pn,
                "balloon": str(r["balloon"]),
                "qty": qty_val,
                "qtyKind": qty_kind,
                "arJustification": ar_just,
                "massEachMg": mass_mg,
                "material": str(r.get("material", "")),
                "cadStatus": mapped_st,
            }
        )

    callout_rows = []
    for r in aligned_callouts:
        pn = str(r["part_number"])
        c_qty, c_kind = _parse_callout_qty(r["qty"], part=pn)
        callout_rows.append(
            {
                "balloon": str(r["balloon"]),
                "partNumber": pn,
                "qty": c_qty,
                "qtyKind": c_kind,
                "material": str(r.get("material", "")),
            }
        )

    cad_part_rows = []
    for r in cad_sorted:
        pn = str(r["part_number"])
        raw_cmass = r.get("mass_each_kg")
        if raw_cmass is None:
            cmass_mg = 0
            missing_mass_items.append(f"cad_parts:{pn}")
        else:
            cmass_mg = _to_mg(raw_cmass, field=f"cad_parts[{pn}].mass_each_kg")
        cad_part_rows.append(
            {
                "partNumber": pn,
                "qty": _strict_discrete_qty(r["qty"], part=pn),
                "massEachMg": cmass_mg,
                "material": str(r.get("material", "")),
            }
        )

    raw_decl_mass = data.get("declared_total_mass_kg")
    if raw_decl_mass is None:
        decl_mass_mg = 0
        missing_mass_items.append("declared_total_mass_kg")
    else:
        decl_mass_mg = _to_mg(raw_decl_mass, field="declared_total_mass_kg")

    missing_mass_sorted = sorted(set(missing_mass_items))

    record = {
        "packageId": str(spec["packageId"]),
        "packageSha256": pkg_sha,
        "embeddedCadStepSha": embedded_cad_sha,
        "revision": doc_revision,
        "declaredTotalMassMg": decl_mass_mg,
        "sourceDigests": source_digests,
        "cadParts": cad_part_rows,
        "bomItems": bom_rows,
        "drawingCallouts": callout_rows,
        "schematicDesigs": [
            {"designator": str(r["designator"]), "partNumber": str(r["part_number"])}
            for r in sch_sorted
        ],
        "bomDesigs": [
            {"designator": str(r["designator"]), "partNumber": str(r["part_number"])}
            for r in bdes_sorted
        ],
        "citedStandards": cited_standards,
        "missingMassItems": missing_mass_sorted,
    }
    known_partial_bom_ug = sum(
        (b["qty"] * b["massEachMg"] * 1000 if b["qtyKind"] == "discrete"
         else (b["qty"] * b["massEachMg"] if b["qtyKind"] == "continuousMilli"
               else b["massEachMg"] * 1000))
        for b in bom_rows
    )
    prov = {
        "packageId": record["packageId"],
        "document_designation": doc_designation,
        "has_agent_assumption": has_unqualified_prov,
        "bad_package_status": bad_pkg_status,
        "path": str(pkg_path),
        "sha256": pkg_sha,
        "embeddedCadStepSha": embedded_cad_sha,
        "n_source_digests": len(source_digests),
        "n_cad_parts": len(record["cadParts"]),
        "n_bom_items": len(record["bomItems"]),
        "n_drawing_callouts": len(record["drawingCallouts"]),
        "n_schematic_desigs": len(record["schematicDesigs"]),
        "cited_standards": cited_standards,
        "missing_mass_items": missing_mass_sorted,
        "mass_rollup_complete": len(missing_mass_sorted) == 0,
        "known_partial_bom_mass_mg": known_partial_bom_ug // 1000,
    }
    return record, prov
