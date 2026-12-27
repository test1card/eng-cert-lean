# eng-cert-lean — Formal Engineering & RKD/ESKD CI Gate (v4.5.0 / Triad 1.2)

Lean 4 (zero Mathlib, standard Lean axioms `[propext, Classical.choice, Quot.sound]` only, `0` `sorryAx`, `0` `ofReduceBool`) verification gate designed as an **additional CI stage** alongside [`mechdfx`](https://github.com/test1card/mechdfx-skill) (`v0.7.0`, CAD/DFM/DFA/SSOT) and [`femis`](https://github.com/test1card/femis-skill) (`v1.6.0`, FEA/CFD/V&V).

It takes:
- a **frozen Charter** (`charter.json`, optionally pinned in CI via `--expected-charter-sha256`), owning ALL acceptance thresholds, `geometryPolicy`, `artifactPolicies`, `runAuditPolicies`, typed `requiredModes` (`physics | rkd | artifact`), `workingClearance` part pairs + bound `solverRunId`, `triadRequirements` (including `experimental_status`), and mandatory `externalCheckPassed` gates (`mechdfx` / `femis` reports),
- a **path-only Manifest** (`manifest.json`) pointing to real 3D `.step` geometry, complete solver bundles (`.dat/.inp/.sta/.log` + `*INCLUDE`s, or MAPDL `.out`/`.err`), raw-table RKD/ESKD `ssot_package.json` + source files on disk, and external tool reports (`externalChecks`, `workingClearances`),

and outputs a Lean 4 kernel-verified **`PROVED` (`GO`, exit `0`)**, **`REFUTED` (`NO-GO`, exit `2`)**, or **`INDETERMINATE` (`NO-GO`, exit `3`)** verdict.

> **Honest Scope & TCB:** A `GO (QUALIFIED/PROVED)` verdict proves **only** that the extracted evidence satisfies the encoded predicates in the frozen `charter.json` inside the Lean 4 kernel. It does **not** prove physical modeling adequacy, replace `mechdfx`/`femis` domain checks (use `externalCheckPassed` in Charter to require their `PASS` reports), OCR drawing PDFs, or authorize fabrication without responsible engineer sign-off and physical/OEM Gate 0 tests.

## Triad End-to-End Demo (CAD → FEM → Lean 4)

A single reproducible command runs the full Triad 1.1 pipeline (`MechDfX v0.6.0` OCCT STEP extraction → `FEMis v1.5.0` CalculiX C3D20 thermo-mechanical gap closure & exact gap-closure GCI → `EngCert v4.4.0` Lean 4 kernel verification) on a 3-solid cryogenic shield assembly (`Shield_S1`, `Vacuum_Vessel`, `Sensor_Bracket`, didactic 3D strip FEA model):

```bash
FEMIS_SCRIPTS_DIR=/path/to/femis-skill/scripts \
MECHDFX_SCRIPTS_DIR=/path/to/mechdfx-skill/scripts \
  python examples/triad_cryo_shield_demo/run_demo.py
```

| Scenario | Input | Verdict / Outcome | What the Lean 4 Kernel Catches / Proves |
|---|---|---|---|
| **1. Rev A (thin gap)** | `cryo_shield_rev_a.step` (1.5 mm gap) + CCX C3D20 `*DLOAD` | `NO-GO / REFUTED` | `g_work_min = 411 um < 1000 um` |
| **2. Rev A + Part-Pair Swap** | CAD & FEM swapped to `Sensor_Bracket` (7.5 mm) | `NO-GO / REFUTED` | `groupPairMatches = false` (Charter expects `Shield_S1 <-> Vacuum_Vessel`) |
| **3. Rev B + Modal Swap** | Forged `QUALIFIED` wrapper pointing to `modal_shield.dat` | `NO-GO / REFUTED` | Raw solver `analysisKind = modal` rejected under thermo-mechanical clearance |
| **4. Rev B + Failed Hardware Test** | `experimental_status = "FAILED"` in `triadRequirements` | `NO-GO / REFUTED` | `Charter.failedExperimentalReqs ≠ []` (`EXPERIMENTAL_VERIFICATION_FAILED`) |
| **5. Rev B (valid design)** | `cryo_shield_rev_b.step` (3.0 mm gap) + CCX C3D20 + gap GCI `PASS` | `GO / PROVED` | `g_work_min = 1911 um >= 1000 um`, 0 open obligations, standard axioms only |

See [`examples/triad_cryo_shield_demo/README.md`](examples/triad_cryo_shield_demo/README.md) for full geometry, CalculiX deck, and GCI details.

## Architecture (`EngCert` v4.5.0 / Triad 1.2 — Mandatory VCRM Coverage, Shared Quantity Catalog, Zero Cryo Bias, Pure-Integer `RatVec3`)

1. **Modular Lean 4 Core (`EngCert/Core/` + `EngCert/Spec.lean`, 34 Universal Theorems):**
   - [`EngCert/Core/Units.lean`](EngCert/Core/Units.lean): coherent `UnitSystem` (`SI_m_kg_s | MM_N_tonne_s | MM_N_kg_ms`) with formal dimensional-consistency theorem `unit_system_power_consistent : force * length * freq = heat * 10^9` (0 axioms).
   - [`EngCert/Core/Physics.lean`](EngCert/Core/Physics.lean): strict 64-hex `isValidSha256Hex`, `AnalysisKind` (`static | thermal | thermoMechanical | modal | buckling | unknown`) with strict fail-closed `metricAllowedForAnalysisKind` (`else false` on unknown metrics!), pure-integer `RatVec3` unit-normal arithmetic (`isUnit`, `sameDir`, `oppositeDir`), `absOrRelWithin`, live OCCT multi-material `submodelMassParity` (`multiMaterialMassParityBounds` on exact milli-mm³ `[lo, hi]` bounds across all 4 extremes), and 3-mesh `GciRawStudy` with primary-data `GciPrimaryCertSound`.
   - [`EngCert/Core/Intervals.lean`](EngCert/Core/Intervals.lean): 3-valued interval qualification (`proved | indeterminate | refuted`) with typed `UncertaintyKind` / `ProvenanceKind` (`agent_assumption` blocked), cross-disciplinary `working_clearance.v1` proof (`g_work_min_um >= g_req_um`) with symmetric part-pair binding (`groupA`/`groupB`), `analysisKind`, and pure-integer `RatVec3` orientation checks (zero decimal-string parsing in Lean!).
   - [`EngCert/Core/RkdSsot.lean`](EngCert/Core/RkdSsot.lean): certified `O(n · L)` character-trie (`StrTrie`) RKD/ESKD table checker scaling cleanly to **500+ BOM rows** without `whnf` timeouts, `QtyKind` (`discrete | continuousMilli | asRequired`), graceful `missingMassItems` (`[RKD/MISSING_PART_MASS]` open obligation without crashing when `mass_each_kg: null`), non-empty material enforcement, explicit `requireStandardsChecked`, strict 64-hex live SHA-256 verification, and 5 universal meta-theorems.
   - [`EngCert/Spec.lean`](EngCert/Spec.lean): mandatory VCRM ↔ Charter ID coverage (`VcrmEntry`, `vcrmEntries`, `vcrmBindings` with 1-to-many `coversVcrmIds`, `qualified_covers_all_mandatory_vcrm_ids`, explicit `excluded` + non-blank `exclusionReason`), 5 separated status fields (`coverage_status`, `analysis_status`, `kernel_verified`, `hardware_test_status`, `human_signoff_status = "REQUIRED"`), exact `[value, hiVal]` `MetricValue` enclosures, typed `ModeSpec`, `SolverRun.primaryFileSha256` & `analysisKind` binding, `workingClearance` bound to verified raw `SolverRun` + live STEP `part_vol_*` + Charter-pinned orientation + live 3-mesh `gciStudyId`, fail-closed `Charter.failedExperimentalReqs = []`, content-verified `triad_envelope.v1` `externalCheckPassed`, `PackageIndeterminate`, and `diagnose_iff_qualified` (34 universal theorems total).
2. **Hardened Fail-Closed Extractors & CLI (`engcert/`, `bin/eng-cert`):**
   - [`engcert/quantity_catalog.json`](engcert/quantity_catalog.json): shared versioned `triad.quantity_catalog.v1.2` (byte-identical across `FEMis`, `MechDfX`, `EngCert`), enforcing fail-closed dimensional checks (`contact_area_mm2` with `"mm"` rejected; `temperature_abs` vs `temperature_delta`).
   - [`engcert/step_extractor.py`](engcert/step_extractor.py): isolated `FREECAD_USER_HOME`, schema `v4.3` exact `[lo, hi]` `occt_metric_bounds` & `*_milli_mm3_bounds`, unclosed + mixed stray shells → `invalid_solids`, collision-free unique naming, ZERO `[:100]` collision truncation, separate `boolean_errors`, self-verifying cache digest.
   - [`engcert/fem_extractor.py`](engcert/fem_extractor.py): consumes standardized `femis.quantity.v1` + `triad_envelope.v1` from `FEMis/scripts/extract_solver.py`, honors `local_observation` / incomplete heat balance (never silently promotes to `heat_net_mW`), unambiguous `file.err` fallback in isolated MAPDL folders, deterministically detects `analysisKind` from raw `.inp`/`.dat`/`.out`, exact `Fraction` sums & `math.isqrt` vector norm bounds, whole-run attestation, mandatory `.inp`/`.sta`/`.log` for CalculiX, full 3-mesh GCI provenance.
   - [`engcert/rkd_extractor.py`](engcert/rkd_extractor.py): strict JSON parsing, graceful `mass_each_kg: null` / `declared_total_mass_kg: null` → `missingMassItems`, `AR` parity with `MechDfX`, `designation`/`doc_id`/`document_id` support, `QtyKind`, missing source files emit `""`, unions `cited_standards` + `bom_items[].standard_ref`.
   - [`engcert/requirements.py`](engcert/requirements.py) & [`engcert/invalidation.py`](engcert/invalidation.py): `triad_requirement.v1` VCRM ↔ Charter coverage & mapping, catalog-driven dimensional checks, domain-neutral thermal warnings & `temp_limit` invalidation (zero `cryo|thermal|hot` mode-name regex bias!), and fail-closed selective invalidation (`bin/eng-cert impact`).
   - [`engcert/init_scanner.py`](engcert/init_scanner.py): artifact-first `eng-cert init` emitting 4 separated files (`charter.draft.json`, `manifest.draft.json`, `scan_report.json`, `decisions.json`) with optional `--out-dir`, `--include-dir <relpath>`, `--standards-dir` / `$TRIAD_STANDARDS_DIR`, thin CSV BOM column inspection (flags ambiguous headers, never copies BOM into drawing callouts), coverage map, and starter diagnosis.
   - [`engcert/pipeline.py`](engcert/pipeline.py): Python 3.11+ compatible, auto-populates `part_vol_mm3:<part>` / `part_vol_milli_mm3:<part>` for `cadLowerBound` / `cadUpperBound`, pure-integer `RatVec3` serialization, strict JSON parsing, atomic `Cert.lean` publication, Lean timeout → `INDETERMINATE`, `verify` enforces pinned `--expected-evidence-sha256`.

## Quick Start

```bash
# 1. Compile EngCert v4.5.0 (Triad 1.2) and audit all 34 universal theorems (standard Lean axioms only; 0 sorryAx, 0 ofReduceBool)
./bin/eng-cert check-spec

# 2. Run the public 3-tool Triad End-to-End Demo (CAD -> FEM -> Lean 4)
python examples/triad_cryo_shield_demo/run_demo.py

# 3. Scaffold 3 separated drafts for a project (fails closed until __CONFIRM_FROM_TZ__ replaced)
./bin/eng-cert init /path/to/project_dir --out-dir ./audit_draft

# 4. Live Domain 1 — gmsh + CalculiX Cantilever Beam
./bin/eng-cert audit --charter cases/cantilever_beam/charter.json --manifest cases/cantilever_beam/manifest_ok.json
./bin/eng-cert audit --charter cases/cantilever_beam/charter.json --manifest cases/cantilever_beam/manifest_bad.json

# 5. Live Domain 2 — 16-solid HX-200 Bolted Flange (PN25 @ 2.5 MPa *DLOAD + raw RKD SSOT)
./bin/eng-cert audit --charter cases/hx200_flange/charter.json --manifest cases/hx200_flange/manifest_ok.json
./bin/eng-cert audit --charter cases/hx200_flange/charter.json --manifest cases/hx200_flange/manifest_flawed.json

# 6. Real Domain 3 — KTI2.000.000 Rev 3.4 (805-solid STEP + CCX/MAPDL + 125-row RKD SSOT)
./bin/eng-cert audit --charter cases/kti2_rev34/charter.json --manifest cases/kti2_rev34/manifest.json --cache-dir .eng-cert-cache

# 7. Full test suite (CLI E2E + randomized Lean==Python fuzzer + 500-row RKD + all P0/P1 Red-Team regressions)
pytest -v
```

See [`VERIFIER_AUTHORING_GUIDE.md`](VERIFIER_AUTHORING_GUIDE.md) and [`docs/SKILL_ENG_CERT.md`](docs/SKILL_ENG_CERT.md) for authoring and triad usage rules.
