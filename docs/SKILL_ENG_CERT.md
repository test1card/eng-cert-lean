---
name: eng-cert
description: >-
  Formal Lean 4 engineering & RKD/ESKD CI verification gate (3rd pillar
  alongside `mechdfx` and `femis`, Triad 1.2). Evaluates a separately frozen
  `charter.json` against raw facts + SHA-256 provenance extracted from 3D STEP
  files, CalculiX/MAPDL solver bundles (`femis.quantity.v1`, raw `analysis_kind`),
  raw-table RKD/ESKD SSOT packages (`ssot_package.json` with `QtyKind` and
  graceful `missingMassItems`), content-verified `triad_envelope.v1` tool reports,
  and cross-disciplinary `working_clearance.v1` stacks (bound to verified
  `SolverRun` + STEP part pairs + pure-integer `RatVec3`), emitting a Lean 4
  kernel-checked `PROVED` (`GO`), `INDETERMINATE`, or `REFUTED` (`NO-GO`) verdict
  (`0` sorryAx, `0` ofReduceBool). Enforces mandatory VCRM <-> Charter ID coverage,
  shared `quantity_catalog.v1.2` dimensional checks, blocks `experimental_status == "FAILED"`,
  and provides domain-neutral `impact` selective invalidation. Use as an additional
  CI/audit gate for mechanical/CAE/RKD packages or when extending `EngCert/Core/`.
  Do NOT use to design CAD/DFM/tolerances (use `mechdfx`) or to set up/solve
  FEA/CFD models (use `femis`).
license: Apache-2.0
metadata:
  version: "4.5.0"
---

# `eng-cert` — Formal Lean 4 Engineering & RKD/ESKD CI Gate (v4.5.0 / Triad 1.2)

> **Third pillar of the engineering triad (`mechdfx` · `femis` · `eng-cert`):**
> - **`mechdfx`** owns hardware reality (CAD, DFA/kinematics, tool access, tolerances, DFM, COTS, BOM/drawings).
> - **`femis`** owns physics & simulation (meshing, BCs/materials, CalculiX/Ansys MAPDL, GCI, V&V, `femis.quantity.v1`, `--from-solver` clearance extraction).
> - **`eng-cert`** is an **additional formal CI gate**: it checks inside the Lean 4 kernel that extracted STEP, solver-bundle (`analysisKind`), RKD, interval, hardware-test status, and cross-disciplinary working-clearance facts match one STEP revision and satisfy every predicate encoded in the engineer's frozen `charter.json`.
>
> **Honest Scope & Status Vocabulary (Never Overclaim):**
> `PASS ≠ QUALIFIED ≠ PROVED ≠ RELEASE-CANDIDATE ≠ APPROVED`.
> `eng-cert` `GO (QUALIFIED/PROVED)` proves **only** that the presented extracted facts satisfy the encoded Charter predicates. It NEVER automatically grants `APPROVED` (human engineer sign-off), never validates physical modeling assumptions, never OCRs PDF drawings, and never replaces hardware bench testing.

## Locating the `eng-cert` CLI (v4.5.0 / Triad 1.2)

Resolve `ENGCERT_ROOT` in this order (confirm `check-spec` reports `EngCert v4.5.0 (Triad 1.2)` and 34 universal theorems):
1. `$ENGCERT_ROOT` if set,
2. `/home/vladimir/projects/eng-cert-lean`.

```bash
export PATH="$HOME/.elan/bin:$PATH"
"$ENGCERT_ROOT/bin/eng-cert" check-spec
```

## Non-Negotiable Rules (Anti-Gaming & Triad 1.2 TCB Contract)

1. **Physical Separation of Goals (`charter.json`) vs Paths (`manifest.json`):**
   - **`charter.json`** owns ALL targets, bounds, `geometryPolicy` (`volTolMm3`, `contactTolMm`), `artifactPolicies` (`extractMetrics`), `runAuditPolicies` (`singleLayerAuditKey`), typed `requiredModes` (`physics | rkd | artifact`), `allowedDetachedParts`, `allowedCollisions`, `rkdCharter`, `workingClearance` (`solverRunId`, `expectedGroupA`, `expectedGroupB`), and optional canonical `triadRequirements` (`triad_requirement.v1`). Pin it in CI with `--expected-charter-sha256 <64-hex>`.
   - **`manifest.json`** holds ONLY typed paths to raw artifacts on disk. Passing tolerance/scale/metric/`analysisKind` overrides raises `ValueError`.
   - **NEVER** edit `charter.json` to make a failing design pass. Fix the CAD/mesh/solver/RKD or escalate the contradiction to the engineer.
2. **External Evidence Content Verification (`triad_envelope.v1`, Anti-Spoofing):**
   - `EngCert` parses `triad_envelope.v1` **directly from the report JSON file on disk** (`tool`, `tool_version`, `check_type`, `revision`, `cad_sha256`, `input_sha256`, `modes_checked`, `checked_items`, `skipped_checks`, `open_limitations`, `status`) and NEVER trusts `ownerTool`/`scope` labels from `manifest.json`.
   - Spoofing a green `PASS` `dfm_inspection` report under an `ssot_bom` requirement returns `NO-GO / REFUTED`.
   - Any non-empty unwhitelisted `skipped_checks`, any `agent_assumption` provenance inside the report, any `DIAGNOSTIC` status, or any mismatch between top-level `status` and `triad_envelope.status` fails closed (`REFUTED`).
3. **Whole-Run Provenance, `analysisKind` Physics Discipline, and RKD `QtyKind`:**
   - Live CalculiX runs verify BOTH live `inp_sha256` AND `dat_sha256` (plus `*INCLUDE` files), require sibling `.inp`, `.sta`, `.log`, record `primaryFileSha256`, and deterministically extract `analysisKind` (`static | thermal | thermo_mechanical | modal | buckling | unknown`) from raw solver decks/outputs (never from manifest).
   - Lean 4 enforces strict fail-closed `metricAllowedForAnalysisKind` (`else false` on unregistered metrics!) on every solver-run requirement (e.g. thermal metrics require `thermal`/`thermoMechanical`, modal metrics require `modal`, buckling requires `buckling`, stress/disp/contact_area require `static`/`thermoMechanical`, blocking modal-run spoofing and unknown metrics).
   - `fem_extractor.py` consumes standardized `quantities[]` (`femis.quantity.v1`) from `FEMis`, honors `local_observation` / incomplete heat balance (never silently falls back to `heat_net_mW`), supports unambiguous isolated MAPDL `file.err` fallback, and groups multi-step thermal flows strictly by `(step, increment, time)`.
   - Coherent `UnitSystem` enum ONLY (`"SI_m_kg_s"`/`"SI-m"`, `"MM_N_tonne_s"`/`"mm-t-s"`, `"MM_N_kg_ms"`/`"mm-kg-ms"`), plus shared `engcert/quantity_catalog.json` (`triad.quantity_catalog.v1.2`, byte-identical across all 3 repos) for fail-closed dimensional checks.
   - RKD `document_header` resolves `designation` / `doc_id` / `document_id` (fail-closed on conflict), supports `QtyKind` (`discrete | continuousMilli | asRequired`) with `AR` parity to `MechDfX`, and handles `mass_each_kg: null` / `declared_total_mass_kg: null` gracefully via `missingMassItems` (`[RKD/MISSING_PART_MASS]` open obligation without crashing).
4. **Mandatory VCRM ↔ Charter Coverage & Hardware Test Gate (`qualified_covers_all_mandatory_vcrm_ids`):**
   - When `triadRequirements` is non-empty, EVERY mandatory (non-excluded) VCRM entry MUST be **semantically implied** by its bound executable Charter requirement(s) (`reqId` or 1-to-many `coversVcrmIds` — matching mode, compatible metric, and equal-or-tighter operator/limit, verified directly inside Lean 4 `vcrmCoveredSemantically`) AND have `analysis_status ∉ {FAIL, REFUTED}` and `experimental_status ∉ {FAIL, FAILED}`; excluded entries require a non-blank `exclusion_reason` and are reported separately in `excluded_vcrm_ids`.
   - Output reports & engineering summaries explicitly separate 5 status fields: `coverage_status`, `analysis_status`, `kernel_verified`, `hardware_test_status`, and `human_signoff_status` (`"REQUIRED"`, never `"APPROVED"`).
   - Any requirement (in `triadRequirements` or `requirements`) with `experimental_status` equal to `"FAILED"` or `"FAIL"` emits `EXPERIMENTAL_VERIFICATION_FAILED` (`severity: "ERROR"`) in `completeness_warnings` AND populates `Charter.failedExperimentalReqs`, forcing a hard Lean 4 kernel `NO-GO / REFUTED` across `audit`, `verify`, and `python_gate` (`qualified_forbids_failed_hardware_test`).
   - `PENDING_HARDWARE` / `IN_PROGRESS` remain non-blocking `EXPERIMENTAL_VERIFICATION_OPEN` warnings.
5. **3-Valued Exit Codes & Stale Certificate Hygiene:**
   - Exit `0` = `QUALIFIED / PROVED` (writes `--out-cert`).
   - Exit `2` = `WITHHELD / REFUTED` (deletes any pre-existing `--out-cert`).
   - Exit `3` = `INDETERMINATE` (kernel-proved `PackageIndeterminate` when an uncertainty interval straddles a requirement bound, OR Lean timeout; deletes any pre-existing `--out-cert`).

---

## Standard Workflow (Triad 1.2 Execution)

### Step 1 — Freeze `charter.json` (with the engineer / TZ)
```bash
"$ENGCERT_ROOT/bin/eng-cert" init <project_dir> [--out-dir <audit_dir>] [--include-dir <relpath>] [--standards-dir <dir>]
# Writes: charter.draft.json (zero _observed numbers), manifest.draft.json, scan_report.json, decisions.json
```
Replace every `"__CONFIRM_FROM_TZ__"` with engineer-confirmed values and save as `charter.json`.

### Step 2 — Produce Raw Artifacts via `mechdfx` + `femis`
- **CAD (`mechdfx`):** export clean named 3D `.step` and emit `triad_envelope.v1` JSON reports (`ssot_bom`, `dfm_inspection`, `tolerance_bearing`, `working_clearance_cad.v1` with `group_a`/`group_b` and `part_pair_binding`, etc.).
- **FEA (`femis`):** mesh directly from that STEP, solve, and emit `<stem>_mesh_manifest.json` + standardized `femis.quantity.v1` (`extract_solver.py`) or `working_clearance_fem.v1` (`clearance_evidence.py --from-solver`, 9 canonical `checked_items`, `group_a`/`group_b`, `analysis_kind`, `status: "QUALIFIED"` required; `DIAGNOSTIC` is rejected).
- **RKD/ESKD (`mechdfx`-compatible `ssot_package.json`):** place standard codes in `bom_items[].standard_ref` (unioned with `cited_standards`), keep `material` non-empty when `requireMaterialOnDraws: true`, and use `cad_status` in `{modeled, bulk_consumable, unmodeled_discrete, consumable, reference}`.

### Step 3 — Run the Formal Lean 4 Gate, Public E2E Demo, and Impact Analysis
```bash
# Public 3-tool Triad 1.1 End-to-End Demo (CAD -> FEM -> Lean 4, 5 live scenarios):
python "$ENGCERT_ROOT/examples/triad_cryo_shield_demo/run_demo.py"

# Formal audit (also reports completeness_warnings & concise engineering summary):
"$ENGCERT_ROOT/bin/eng-cert" audit \
  --charter charter.json \
  --manifest manifest.json \
  --expected-charter-sha256 <64-hex> \
  --out-cert Cert.lean \
  --out-evidence evidence_bundle.json \
  --json

# Re-verify an extracted evidence bundle directly against a frozen charter (raw unbundled JSON requires --expected-evidence-sha256, or explicit --allow-unpinned-raw for local debug).
# Upgrade note (<= v4.2 -> v4.4): STEP cache schema is `v4.3`, MetricValue carries exact `[value, hiVal]` & `*_milli_mm3` bounds, and SolverRun carries `primaryFileSha256` & `analysisKind` —
# re-extract pre-v4.4 evidence packages from source files via `audit --out-evidence` and pin the new `evidence_sha256` before calling `verify`:
"$ENGCERT_ROOT/bin/eng-cert" verify --charter charter.json --evidence evidence_bundle.json --expected-evidence-sha256 <64-hex> --json

# Selective invalidation before re-running expensive solvers (fail-closed on unknown facets):
"$ENGCERT_ROOT/bin/eng-cert" impact \
  --charter charter.json \
  --manifest manifest.json \
  --changed material:S1 \
  --changed drawing_designation:001 \
  --json
```

---

## Complete Schema Reference (v4.5.0 / Triad 1.2)

### Supported `Requirement` types inside `charter.json.requirements`
- `runUnitSystem` (covers NO mode): `{"reqId", "type": "runUnitSystem", "mode", "runId", "expectedUnits": "SI_m_kg_s"|"MM_N_tonne_s"|"MM_N_kg_ms"}`
- `runParity` (covers `.physics`): `{"reqId", "type": "runParity", "mode", "runId", "metric", "target", "absTol", "relTolPermille"}`
- `runLowerBound` / `runUpperBound` (covers `.physics`): `{"reqId", "type": "runLowerBound"|"runUpperBound", "mode", "runId", "metric", "minVal"|"maxVal"}`
- `submodelMassParity` (covers `.physics`): `{"reqId", "type": "submodelMassParity", "mode", "runId", "parts": [{"partName": "*"|"<STEP Label>", "densityKgM3": 7850}], "tolPermille": 15}` (resolves exact `[lo, hi]` `part_vol_milli_mm3:<part>` / `total_volume_milli_mm3` first, cross-checked against `part_vol_mm3` / `total_volume_mm3`, verifying all 4 extreme endpoint combinations)
- `crossSolver` (covers `.physics`): `{"reqId", "type": "crossSolver", "mode", "runA", "runB", "metric", "absTol", "relTolPermille"}`
- `gciConverged` (covers `.physics`): `{"reqId", "type": "gciConverged", "mode", "studyId", "targetRunId", "qoiKey", "formalOrderMilli", "maxGciPermille", "allowMarginal": false}`
- `intervalUpperBound` / `intervalLowerBound` (covers `.physics`, 3-valued `PROVED | INDETERMINATE | REFUTED`):
  `{"reqId", "type": "intervalUpperBound", "mode", "runId", "metric", "limit", "allowedUncertaintyKinds": ["gci_bound", "interval_bound"]}`
  - Typed `UncertaintyKind`: `interval_bound`, `gci_bound`, `sensitivity_bound`, `statistical_ci`, `empirical_spread` (never conflated!).
  - Canonical example (`T <= 70 K`): `65 ± 2` → `PROVED` (exit 0), `69 ± 2` → `INDETERMINATE` (exit 3), `74 ± 2` → `REFUTED` (exit 2).
- `workingClearance` (covers `.physics`, cross-disciplinary `working_clearance.v1`, 3-valued):
  `{"reqId", "type": "workingClearance", "mode", "clearanceId", "solverRunId", "gciStudyId", "nsetA", "nsetB", "closureMode", "direction", "expectedGroupA": ["Shield_S1"], "expectedGroupB": ["Vacuum_Vessel"], "gReqUm": 1000, "allowedUncertaintyKinds": ["gci_bound", "interval_bound"]}`
  - Proves `g_work_min_um = g_cad_min_um - dg_mfg_um - dg_asm_um - dg_thermal_um - dg_mech_um - u_num_um >= g_req_um` with matching `cad_sha256` across CAD & FEM, live no-disk-cache OCCT STEP re-verification when `measured_cad`, symmetric part-pair match (`groupA`/`groupB`) across CAD, FEM & Charter, live STEP existence of every part in `expectedGroupA ++ expectedGroupB`, verified raw `SolverRun` binding (`solverSha256 == primaryFileSha256 ∨ bundleSha256`, admissible `analysisKind`, Charter-pinned `(nsetA, nsetB, closureMode, direction)` orientation, and live `dg_thermal_um + dg_mech_um >= live_dg_um`), live 3-mesh `gciStudyId` binding (`u_num_um >= gciFineAbsUmCeil > 0` for `gci_bound`), non-negative penalties, ZERO `agent_assumption`, and `QUALIFIED` FEM status.
  - Reference live demos: `cases/working_clearance_demo/` (5 states) and `examples/triad_cryo_shield_demo/` (full 3-tool CAD → FEM → Lean 4).
- `cadLowerBound` / `cadUpperBound` (covers NO mode): `{"reqId", "type", "metric", "minVal"|"maxVal"}`
- `rkdPackage` (covers `.rkd` / `.artifact` ONLY): `{"reqId", "type": "rkdPackage", "mode", "packageId", "rkdCharter": {...}}`
- `artifactBound` (covers `.artifact` ONLY): `{"reqId", "type": "artifactBound", "mode", "artifactId", "metric", "minVal", "maxVal"}`
- `externalCheckPassed` (covers `.artifact` ONLY): `{"reqId", "type": "externalCheckPassed", "mode", "checkId", "expectedOwner", "expectedScope", "allowWarn": false, "requiredItems": [], "allowedSkipped": []}`

### Completeness Warnings & Selective Invalidation (`impact`)
- **Failed hardware test (`EXPERIMENTAL_VERIFICATION_FAILED`, `severity: "ERROR"`):** emitted and hard-blocked inside Lean 4 (`NO-GO / REFUTED`) whenever any requirement has `experimental_status` in `{"FAILED", "FAIL"}`.
- **Thermal completeness warning (`THERMAL_MODE_MISSING_TEMP_BOUND`):** domain-neutral — ANY mode checking heat flux (`heat_*`) with zero temperature bounds (`temp_*` / `max_temp_*`) emits a warning (zero `cryo|thermal|hot` mode-name regex bias).
- **`bin/eng-cert impact` facets:** `material:<obj>`, `wall_thickness:<obj>`, `sensor_pn:<pn>`, `torque:<joint>`, `load_case:<mode>`, `temp_limit:<obj>` (driven by explicit `ModeSpec.physicsTags` or presence of heat/temp metrics), `drawing_designation:<doc>` (plus explicit `dependsOn` / `triadRequirements[].depends_on`). Unknown facets fail closed and invalidate ALL requirements and checks.

## Extending `EngCert/Core/`
Read `$ENGCERT_ROOT/VERIFIER_AUTHORING_GUIDE.md` first. Keep zero Mathlib, zero `sorryAx`, zero `ofReduceBool`, preserve `diagnose_iff_qualified` and `package_indeterminate_implies_not_qualified`, and prove non-trivial domain invariants rather than wrapping Python booleans.
