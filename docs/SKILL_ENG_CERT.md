---
name: eng-cert
description: >-
  Formal Lean 4 engineering & RKD/ESKD CI verification gate (3rd pillar
  alongside `mechdfx` and `femis`). Evaluates a separately frozen `charter.json`
  against raw facts + SHA-256 provenance extracted from 3D STEP files, complete
  CalculiX/MAPDL solver bundles, and raw-table RKD/ESKD SSOT packages
  (`ssot_package.json`), emitting a Lean 4 kernel-checked `PROVED` (`GO`),
  `REFUTED` (`NO-GO`), or `INDETERMINATE` verdict (`0` sorryAx, `0` ofReduceBool).
  Use as an additional CI/audit gate for mechanical/CAE/RKD packages or when
  extending `EngCert/Core/`. Do NOT use to design CAD/DFM/tolerances (use
  `mechdfx`) or to set up/solve FEA/CFD models (use `femis`).
license: Apache-2.0
metadata:
  version: "4.2.0"
---

# `eng-cert` — Formal Lean 4 Engineering & RKD/ESKD CI Gate

> **Third pillar of the engineering triad (`mechdfx` · `femis` · `eng-cert`):**
> - **`mechdfx`** owns hardware reality (CAD, DFA/kinematics, tool access, tolerances, DFM, COTS, BOM/drawings).
> - **`femis`** owns physics & simulation (meshing, BCs/materials, CalculiX/Ansys MAPDL, GCI, V&V).
> - **`eng-cert`** is an **additional formal CI gate**: it checks inside the Lean 4 kernel that the extracted STEP, solver-bundle, and raw RKD facts match one STEP revision and satisfy every predicate encoded in the engineer's frozen `charter.json`.
>
> **Honest Scope (Never Overclaim):** `eng-cert` `GO (QUALIFIED/PROVED)` proves **only** that the presented extracted facts satisfy the encoded Charter predicates. It does **NOT** automatically grant `RELEASE-CANDIDATE`, validate physical modeling assumptions, OCR PDF drawings, or replace `mechdfx`/`femis` scripts and responsible engineer / OEM Gate 0 / hardware bench sign-off.

## Locating the `eng-cert` CLI (v4.2)

Resolve `ENGCERT_ROOT` in this order (confirm `check-spec` reports `EngCert v4.2` and 13 theorems):
1. `$ENGCERT_ROOT` if set,
2. `/home/vladimir/projects/eng-cert-lean`.

```bash
export PATH="$HOME/.elan/bin:$PATH"
"$ENGCERT_ROOT/bin/eng-cert" check-spec
```

## Non-Negotiable Rules (Anti-Gaming & TCB Contract)

1. **Physical Separation of Goals (`charter.json`) vs Paths (`manifest.json`):**
   - **`charter.json`** owns ALL targets, bounds, `geometryPolicy` (`volTolMm3`, `contactTolMm`), `artifactPolicies` (`extractMetrics`), `runAuditPolicies` (`singleLayerAuditKey`), typed `requiredModes` (`physics | rkd | artifact`), `allowedDetachedParts`, `allowedCollisions`, and `rkdCharter`. Freeze it with the engineer before running CI, and pin it in CI with `--expected-charter-sha256 <64-hex>`.
   - **`manifest.json`** holds ONLY typed paths to raw artifacts on disk. Passing `volTolMm3`, `contactTolMm`, `extractMetrics`, `singleLayerAuditKey`, `precomputedCad`, `allowedCollisionPairs`, `geometry.measurements`, `extraMetrics`, `cadHashOverride`, `includeSiblings`, `modeIndex`, or free-floating unit multipliers raises `ValueError`.
   - **NEVER** edit `charter.json` to make a failing design pass. Fix the CAD/mesh/solver/RKD or escalate the contradiction to the engineer.
2. **Whole-Run Provenance (`cadHash` & `dat_sha256`):**
   - Every live CalculiX run (`meshManifestPath`) MUST verify BOTH live `inp_sha256` AND live `dat_sha256` (plus any `include_sha256s` for `*INCLUDE` files) alongside `step_sha256`. Sibling `.inp`, `.sta`, AND `.log` are all mandatory beside `.dat`.
   - Every 3-mesh GCI study MUST provide provenance manifests (`meshManifestPath`, `medMeshManifestPath`, `coarseMeshManifestPath` or `*ProvenanceManifestPath`) and complete healthy runs on ALL 3 grids in the **same `unitSystem`** as `targetRunId`.
   - Every RKD package links via valid 64-hex SHA-256 digests (`source_artifacts.cad_step.sha256`); missing files emit `""` and fail closed.
3. **Strict JSON & Coherent Units:**
   - Duplicate JSON keys, `NaN`/`Infinity`, string `"false"` booleans, and unknown top-level keys are rejected fail-closed.
   - Coherent `UnitSystem` enum ONLY: `"SI_m_kg_s"` (W, Hz), `"MM_N_tonne_s"` (mW = N·mm/s, Hz), `"MM_N_kg_ms"` (kW = kN·mm/ms, kHz = cycles/ms).
4. **Exit Codes & Stale Certificate Hygiene:**
   - Exit `0` = `QUALIFIED / PROVED` (writes `--out-cert`).
   - Exit `2` = `WITHHELD / REFUTED` (deletes any pre-existing `--out-cert` so stale green certificates never survive).
   - Exit `3` = `INDETERMINATE` (e.g., Lean timeout; deletes any pre-existing `--out-cert`).

---

## Standard Workflow (Triad Execution)

### Step 1 — Freeze `charter.json` (with the engineer / TZ)
```bash
"$ENGCERT_ROOT/bin/eng-cert" init <project_dir> --out-dir <audit_dir>
# Writes: charter.draft.json (zero _observed numbers), manifest.draft.json, scan_report.json
```
Replace every `"__CONFIRM_FROM_TZ__"` with engineer-confirmed values and save as `charter.json`.

### Step 2 — Produce Raw Artifacts via `mechdfx` + `femis`
- **CAD (`mechdfx`):** export clean named 3D `.step` (unique `Label` per part; no unclosed/stray `TopoDS_Shell`s) and run applicable `mechdfx` DFA/DFM/tolerance/SSOT scripts directly.
- **FEA (`femis`):** mesh directly from that STEP, solve, and emit `<stem>_mesh_manifest.json` binding STEP → INP → DAT/STA/LOG:
  ```json
  {
    "schema": "engcert.run_manifest.v4.1",
    "step_file": "assembly.step",
    "step_sha256": "<64-hex sha256 of assembly.step>",
    "inp_file": "run.inp",
    "inp_sha256": "<64-hex sha256 of run.inp>",
    "dat_file": "run.dat",
    "dat_sha256": "<64-hex sha256 of run.dat>",
    "sta_sha256": "<64-hex sha256 of run.sta>",
    "log_sha256": "<64-hex sha256 of run.log>"
  }
  ```
  - **Minimal CalculiX `.inp` output cards (on the LAST `*STEP`, never `FREQUENCY=0`; coverage is intersected with ACTUAL `.dat` IDs!):**
    ```text
    *NODE PRINT, NSET=<FULL_BC_NSET>, TOTALS=ONLY
    RF
    *NODE PRINT, NSET=NALL
    U
    *EL PRINT, ELSET=E_GAUGE
    S
    ```
    For `mesh_mass_g` + `mode_1_mHz`, run a `*FREQUENCY` step (plain `*STATIC` does not emit `TOTAL EFFECTIVE MASS`).
  - **3-Mesh GCI grid sizing:** When `hValuesMm` is omitted, `eng-cert` computes `h_i = N_elems^(-1/3)` from each `.inp`. Target **≥ 2.3× element-count growth per level** so `r21, r32 >= 1.30`. Freeze `formalOrderMilli = round(formalOrder * 1000)` in `charter.json` (`gci.py` flags `marginal` if `|p_obs - formalOrder|/formalOrder > 25%` or `r < 1.30`; reasons appear in `extraction.gci[].warnings`).
- **RKD/ESKD (`mechdfx`-compatible `ssot_package.json`):** Place standard codes in `bom_items[].standard_ref` (unioned with `cited_standards` if present), keep `material` non-empty when `requireMaterialOnDraws: true`, and use `cad_status` in `{modeled, bulk_consumable, unmodeled_discrete, consumable, reference}`. Run `mechdfx/scripts/ssot_bom_check.py` as well as `eng-cert audit`, and bind the `mechdfx` report into `charter.json` via `externalCheckPassed` so a `FAIL`/`WARN`/`INCONCLUSIVE` report holds the package.

### Step 3 — Run the Formal Lean 4 Gate (and Re-Verify)
```bash
"$ENGCERT_ROOT/bin/eng-cert" audit \
  --charter charter.json \
  --manifest manifest.json \
  --expected-charter-sha256 <64-hex> \
  --out-cert Cert.lean \
  --out-evidence evidence_bundle.json \
  --json

# Re-verify an extracted evidence bundle directly against a frozen charter:
"$ENGCERT_ROOT/bin/eng-cert" verify --charter charter.json --evidence evidence_bundle.json --json
```

---

## Complete Schema Reference (v4.2)

### `charter.json` top-level skeleton
```json
{
  "projectName": "My_Assembly",
  "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.20},
  "requiredModes": [
    {"name": "static", "kind": "physics"},
    {"name": "modal",  "kind": "physics"},
    {"name": "rkd",    "kind": "rkd"}
  ],
  "allowedDetachedParts": [],
  "allowedCollisions": [],
  "artifactPolicies": {},
  "runAuditPolicies": {},
  "requirements": [ ... ]
}
```

### Supported `Requirement` types inside `charter.json.requirements`
- `runUnitSystem` (does NOT cover a mode): `{"reqId", "type": "runUnitSystem", "mode", "runId", "expectedUnits": "SI_m_kg_s"|"MM_N_tonne_s"|"MM_N_kg_ms"}`
- `runParity` (covers `.physics`): `{"reqId", "type": "runParity", "mode", "runId", "metric", "target", "absTol", "relTolPermille"}`
- `runLowerBound` / `runUpperBound` (covers `.physics`): `{"reqId", "type", "mode", "runId", "metric", "minVal"|"maxVal"}`
  - Auto-extracted run metrics: `reaction_mag_mN`, `reaction_fx_mN`, `reaction_fy_mN`, `reaction_fz_mN`, `applied_pressure_kPa_min`, `applied_pressure_kPa_max`, `dload_face_count`, `mesh_mass_g`, `max_disp_um`, `max_mises_kPa`, `mode_1_mHz`, `buckling_sf_milli`, `has_negative_buckling`, `min_signed_buckling_sf_milli`, `heat_abs_mW`, `heat_net_mW`, `max_temp_mK`, `min_temp_mK`, `stress_elset_coverage_permille`, `disp_nset_coverage_permille`, `rf_boundary_coverage_permille`, `single_layer_pct`.
- `submodelMassParity` (covers `.physics`): `{"reqId", "type": "submodelMassParity", "mode", "runId", "parts": [{"partName": "*"|"<STEP Label>", "densityKgM3": 7850}], "tolPermille": 15}` (unique parts, positive densities, `"*"` cannot mix with named parts).
- `crossSolver` (covers `.physics`): `{"reqId", "type": "crossSolver", "mode", "runA", "runB", "metric", "absTol", "relTolPermille"}`
- `gciConverged` (covers `.physics`): `{"reqId", "type": "gciConverged", "mode", "studyId", "targetRunId", "qoiKey", "formalOrderMilli", "maxGciPermille", "allowMarginal": false}`
- `cadLowerBound` / `cadUpperBound` (covers NO mode): `{"reqId", "type", "metric", "minVal"|"maxVal"}`
- `rkdPackage` (covers `.rkd` / `.artifact` ONLY): `{"reqId", "type": "rkdPackage", "mode", "packageId", "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": true, "requireE4Schematic": false, "requireStandardsChecked": false, "allowedStandards": []}}`
- `artifactBound` (covers `.artifact` ONLY): `{"reqId", "type": "artifactBound", "mode", "artifactId", "metric", "minVal", "maxVal"}`
- `externalCheckPassed` (covers `.rkd` / `.artifact` ONLY): `{"reqId", "type": "externalCheckPassed", "mode", "checkId", "expectedOwner": "mechdfx", "expectedScope": "cad_bom_ssot", "allowWarn": false}` — binds an external `mechdfx`/`femis` JSON report + input SHA-256 + STEP provenance (`manifest.externalChecks[]`) so missing/`FAIL`/`WARN`/`INCONCLUSIVE` holds `NO-GO`.

### `manifest.json` top-level skeleton (paths ONLY)
```json
{
  "revision": "Rev 1",
  "geometry": {"stepPath": "cad/asm.step"},
  "runs": [
    {"runId": "static_fine", "mode": "static", "unitSystem": "MM_N_tonne_s",
     "path": "fem/fine.dat", "meshManifestPath": "fem/fine_mesh_manifest.json"}
  ],
  "gciStudies": [
    {"studyId": "disp_gci", "mode": "static", "unitSystem": "MM_N_tonne_s",
     "qoiKey": "max_disp_um", "formalOrder": 2.0,
     "finePath": "fem/fine.dat", "medPath": "fem/med.dat", "coarsePath": "fem/coarse.dat",
     "meshManifestPath": "fem/fine_mesh_manifest.json",
     "medMeshManifestPath": "fem/med_mesh_manifest.json",
     "coarseMeshManifestPath": "fem/coarse_mesh_manifest.json"}
  ],
  "rkdPackages": [{"packageId": "rkd", "ssotPackagePath": "rkd/ssot_package.json"}],
  "artifacts": [],
  "externalChecks": []
}
```

### `ssot_package.json` item-level skeleton (self-consistent & shared with `mechdfx`)
```json
{
  "document_header": {"document_id": "ASM-001", "revision": "Rev 1"},
  "declared_total_mass_kg": 0.126259,
  "source_artifacts": {
    "cad_step": {"path": "../cad/asm.step", "sha256": "<64-hex>"},
    "bom_csv":  {"path": "bom.csv",         "sha256": "<64-hex>"}
  },
  "cad_parts": [
    {"part_number": "ASM-001-01",  "qty": 1, "mass_each_kg": 0.120931, "material": "PETG"},
    {"part_number": "ISO-4762-M4", "qty": 2, "mass_each_kg": 0.002664, "material": "Steel 8.8"}
  ],
  "bom_items": [
    {"balloon": "1", "part_number": "ASM-001-01", "qty": 1, "mass_each_kg": 0.120931,
     "material": "PETG", "standard_ref": null, "cad_status": "modeled"},
    {"balloon": "2", "part_number": "ISO-4762-M4", "qty": 2, "mass_each_kg": 0.002664,
     "material": "Steel 8.8", "standard_ref": "ISO 4762", "cad_status": "modeled"}
  ],
  "drawing_callouts": [
    {"balloon": "1", "part_number": "ASM-001-01",  "qty": 1, "material": "PETG"},
    {"balloon": "2", "part_number": "ISO-4762-M4", "qty": 2, "material": "Steel 8.8"}
  ],
  "schematic_designators": [],
  "bom_designators": []
}
```

## Extending `EngCert/Core/`
Read `$ENGCERT_ROOT/VERIFIER_AUTHORING_GUIDE.md` first. Keep zero Mathlib, zero `sorryAx`, zero `ofReduceBool`, preserve `diagnose_iff_qualified`, and prove non-trivial domain invariants rather than wrapping Python booleans.
