#!/usr/bin/env python3
"""Raw-table RKD / ESKD SSOT extractor feeding `EngCert.Core.RkdSsot`.

Zero `"status": "PASS"` booleans: reads raw CAD part tables, BOM tables, drawing callouts,
E3/E4 schematic designators, declared title-block mass, and live-rehashes EVERY declared
PDF/CSV/STEP source artifact on disk.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from engcert.step_extractor import sha256_file

_STD_RE = re.compile(
    r"\b(?:ГОСТ\s*Р?\s*\d+(?:\.\d+)*-\d{2,4}|DIN\s*\d+(?:-\d+)?|ISO\s*\d+(?:-\d+)?|ASME\s+[A-Z0-9.-]+)\b",
    re.IGNORECASE,
)


def _to_mg(kg: float) -> int:
    return int(round(float(kg) * 1_000_000.0))


def _map_cad_status(raw: str) -> str:
    low = str(raw).strip().lower()
    if low == "modeled":
        return "modeled"
    if low == "reference":
        return "reference"
    return "consumable"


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
    data = json.loads(pkg_path.read_text(encoding="utf-8"))

    # 1. Re-hash EVERY declared source artifact on disk (fail-closed if missing!)
    src_map = data.get("source_artifacts", {})
    source_digests = []
    embedded_cad_sha = ""
    for key, info in sorted(src_map.items()):
        ap = Path(info["path"])
        if not ap.is_absolute():
            ap = (pkg_path.parent / ap).resolve()
        expected = str(info.get("sha256", ""))
        actual = sha256_file(ap) if ap.is_file() else "FILE_MISSING"
        source_digests.append(
            {
                "artifactKey": str(key),
                "expectedSha256": expected,
                "actualSha256": actual,
            }
        )
        if key == "cad_step":
            embedded_cad_sha = expected

    # 2. Canonical ordering for O(n) Lean verification (untrusted sort; Lean verifies sortedness + 1:1 alignment!)
    cad_sorted = sorted(data.get("cad_parts", []), key=lambda r: str(r["part_number"]))
    bom_sorted = sorted(data.get("bom_items", []), key=lambda r: str(r["part_number"]))

    # Align drawing callouts 1:1 with bom_sorted by balloon; preserve extras so Lean catches ghost balloons!
    raw_callouts = list(data.get("drawing_callouts", []))
    call_by_balloon: dict[str, list[dict[str, Any]]] = {}
    for c in raw_callouts:
        call_by_balloon.setdefault(str(c["balloon"]), []).append(c)

    aligned_callouts: list[dict[str, Any]] = []
    used_balloons: set[str] = set()
    for b in bom_sorted:
        bal = str(b["balloon"])
        if bal in call_by_balloon and call_by_balloon[bal]:
            aligned_callouts.append(call_by_balloon[bal].pop(0))
            used_balloons.add(bal)
    # Append any leftover/ghost callouts so Lean sees them and fails!
    for bal in sorted(call_by_balloon):
        aligned_callouts.extend(call_by_balloon[bal])

    sch_sorted = sorted(data.get("schematic_designators", []), key=lambda r: str(r["designator"]))
    bdes_sorted = sorted(data.get("bom_designators", []), key=lambda r: str(r["designator"]))

    # 3. Extract cited standard codes: prefer top-level `cited_standards`, else harvest `bom_items[].standard_ref`
    #    (100% compatible with strict `mechdfx/scripts/ssot_bom_check.py` schema which has additionalProperties: false!)
    cited_standards: list[str] = list(data.get("cited_standards", []))
    if not cited_standards:
        from_bom = sorted(
            {
                str(r["standard_ref"]).strip()
                for r in bom_sorted
                if r.get("standard_ref") is not None and str(r.get("standard_ref")).strip()
            }
        )
        cited_standards = from_bom
    if not cited_standards and spec.get("scanStandardsInHeader"):
        hdr_text = json.dumps(data.get("document_header", {}), ensure_ascii=False)
        cited_standards = sorted(set(_STD_RE.findall(hdr_text)))

    record = {
        "packageId": str(spec["packageId"]),
        "packageSha256": pkg_sha,
        "embeddedCadStepSha": embedded_cad_sha,
        "declaredTotalMassMg": _to_mg(data["declared_total_mass_kg"]),
        "sourceDigests": source_digests,
        "cadParts": [
            {
                "partNumber": str(r["part_number"]),
                "qty": int(r["qty"]),
                "massEachMg": _to_mg(r["mass_each_kg"]),
                "material": str(r.get("material", "")),
            }
            for r in cad_sorted
        ],
        "bomItems": [
            {
                "partNumber": str(r["part_number"]),
                "balloon": str(r["balloon"]),
                "qty": int(r["qty"]),
                "massEachMg": _to_mg(r["mass_each_kg"]),
                "material": str(r.get("material", "")),
                "cadStatus": _map_cad_status(r.get("cad_status", "modeled")),
            }
            for r in bom_sorted
        ],
        "drawingCallouts": [
            {
                "balloon": str(r["balloon"]),
                "partNumber": str(r["part_number"]),
                "qty": int(r["qty"]),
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
    }
    return record, prov
