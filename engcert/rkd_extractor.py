#!/usr/bin/env python3
"""Raw-table RKD / ESKD SSOT extractor feeding `EngCert.Core.RkdSsot` (v4.1).

Hardened against v4.0.1 Red-Team findings:
  - Missing source files emit `actualSha256 = ""` (NEVER `"FILE_MISSING"` sentinel!).
  - Unions top-level `cited_standards` AND every `bom_items[].standard_ref` (cannot hide a
    rogue standard in a BOM row behind a clean top-level list!).
  - Strict integer `qty` validation (rejects `1.9`, booleans, negative numbers, and `"AR"`).
  - Strict `cad_status` whitelist (rejects unknown strings instead of silently mapping to consumable).
"""
from __future__ import annotations

import json
import math
import re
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


def _to_mg(kg: Any, *, field: str = "mass") -> int:
    if isinstance(kg, bool) or not isinstance(kg, (int, float)) or not math.isfinite(float(kg)) or float(kg) < 0.0:
        raise ValueError(f"Invalid non-negative numeric {field}: {kg!r}")
    return int(round(float(kg) * 1_000_000.0))


def _strict_qty(raw: Any, *, part: str) -> int:
    if isinstance(raw, bool):
        raise ValueError(f"Boolean qty forbidden for part {part!r}: {raw!r}")
    if isinstance(raw, int):
        if raw < 0:
            raise ValueError(f"Negative qty forbidden for part {part!r}: {raw!r}")
        return raw
    if isinstance(raw, float):
        if math.isfinite(raw) and raw >= 0.0 and raw.is_integer():
            return int(raw)
        raise ValueError(f"Non-integer qty {raw!r} for part {part!r} (fractional quantities must be explicitly modeled)")
    raise ValueError(f"Non-numeric qty {raw!r} for part {part!r} (e.g. 'AR' requires explicit handling)")


def _map_cad_status(raw: Any, *, part: str) -> str:
    key = str(raw).strip().lower()
    if key not in _CAD_STATUS_MAP:
        raise ValueError(
            f"Unknown cad_status {raw!r} for part {part!r}; expected one of {sorted(_CAD_STATUS_MAP)}"
        )
    return _CAD_STATUS_MAP[key]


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

    data = json.loads(
        pkg_path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_dup_pairs,
        parse_constant=_reject_const,
    )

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

    # 3. P0-7 fix: ALWAYS take the UNION of top-level `cited_standards` AND every `bom_items[].standard_ref`!
    std_set: set[str] = {str(s).strip() for s in data.get("cited_standards", []) if str(s).strip()}
    for r in bom_sorted:
        sr = r.get("standard_ref")
        if sr is not None and str(sr).strip():
            std_set.add(str(sr).strip())
    if spec.get("scanStandardsInHeader"):
        hdr_text = json.dumps(data.get("document_header", {}), ensure_ascii=False)
        std_set.update(_STD_RE.findall(hdr_text))
    cited_standards = sorted(std_set)

    record = {
        "packageId": str(spec["packageId"]),
        "packageSha256": pkg_sha,
        "embeddedCadStepSha": embedded_cad_sha,
        "declaredTotalMassMg": _to_mg(data["declared_total_mass_kg"], field="declared_total_mass_kg"),
        "sourceDigests": source_digests,
        "cadParts": [
            {
                "partNumber": str(r["part_number"]),
                "qty": _strict_qty(r["qty"], part=str(r["part_number"])),
                "massEachMg": _to_mg(r["mass_each_kg"], field=f"cad_parts[{r['part_number']}].mass_each_kg"),
                "material": str(r.get("material", "")),
            }
            for r in cad_sorted
        ],
        "bomItems": [
            {
                "partNumber": str(r["part_number"]),
                "balloon": str(r["balloon"]),
                "qty": _strict_qty(r["qty"], part=str(r["part_number"])),
                "massEachMg": _to_mg(r["mass_each_kg"], field=f"bom_items[{r['part_number']}].mass_each_kg"),
                "material": str(r.get("material", "")),
                "cadStatus": _map_cad_status(r.get("cad_status", "modeled"), part=str(r["part_number"])),
            }
            for r in bom_sorted
        ],
        "drawingCallouts": [
            {
                "balloon": str(r["balloon"]),
                "partNumber": str(r["part_number"]),
                "qty": _strict_qty(r["qty"], part=str(r["part_number"])),
                "material": str(r.get("material", "")),
            }
            for r in aligned_callouts
        ],
        "schematicDesigs": [
            {"designator": str(r["designator"]), "partNumber": str(r["part_number"])}
            for r in sch_sorted
        ],
        "bomDesigs": [
            {"designator": str(r["designator"]), "partNumber": str(r["part_number"])}
            for r in bdes_sorted
        ],
        "citedStandards": cited_standards,
    }
    prov = {
        "packageId": record["packageId"],
        "path": str(pkg_path),
        "sha256": pkg_sha,
        "embeddedCadStepSha": embedded_cad_sha,
        "n_source_digests": len(source_digests),
        "n_cad_parts": len(record["cadParts"]),
        "n_bom_items": len(record["bomItems"]),
        "n_drawing_callouts": len(record["drawingCallouts"]),
        "n_schematic_desigs": len(record["schematicDesigs"]),
        "cited_standards": cited_standards,
    }
    return record, prov
