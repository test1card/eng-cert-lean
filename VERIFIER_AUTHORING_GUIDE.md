# Verifier Authoring Guide — Building & Red-Teaming Formal Verifiers for RKD/ESKD and Engineering Packages

This guide distills the concrete architecture, Lean 4 kernel patterns, TCB boundaries, and Red-Team lessons proven in `eng-cert-lean` v4 (verified across 3 live domains: Cantilever Beam, HX-200 Bolted Flange, and KTI2.000.000 Rev 3.4 with 805 STEP solids and a 125-row RKD/ESKD package).

---

## 1. Honest TCB & The Proof-Theater Filter

Before writing a single line of Lean 4, answer one question brutally: **what is Lean proving that a 50-line Python script cannot silently break?**

| Task | Put in Lean 4? | Why |
|---|---|---|
| Raw-table **RKD/ESKD bijections** (CAD ↔ SP/BOM ↔ SB callouts ↔ E3/E4 designators ↔ mg mass rollup ↔ live SHA-256 digests) | **YES** | Relational completeness, duplicate/ghost detection, exact integer rollups, and `diagnose = [] ↔ Sound` guarantee zero silent check drops. |
| **Multi-material mass / energy / unit consistency** (`UnitSystem` enum, `∑ V_i · ρ_i`, `absOrRelWithin` at zero balance) | **YES** | Eliminates free-floating JSON conversion factors and zero-division bugs (`sum Q = 0`). |
| **GCI raw-data convergence invariants** (`r21 ≥ 1.3`, `r32 ≥ 1.3`, `(f2-f1)(f3-f2) > 0`, `|e21| < |e32|`, `fineBundleSha256 = targetRun.bundleSha256`) | **YES** | Prevents Python "trust-me" booleans, stale GCI reuse, tied-grid gaming, and QoI swapping. |
| **Diagnostic completeness** (`diagnosePackage c p = [] ↔ QualifiedPackage c p`) | **YES** | Mathematically forbids a check being added to the spec without appearing in diagnostics, or vice versa. |
| Wrapping a Python `"status": "PASS"` boolean or `val <= maxVal` | **NO (proof theater)** | If Python decides PASS/FAIL and Lean only checks `passed == true`, the TCB is still 100% Python. Delete the boolean and pass the raw table/numbers into Lean. |
| PDF text/table extraction, OCR, OpenCASCADE B-Rep booleans, FEM solving | **NO (external TCB)** | Keep in isolated, deterministic, fail-closed Python/C++ extractors that emit **raw facts + SHA-256 + line numbers**. |

**Rule of thumb:** Lean 4 owns **normative logic, cross-artifact identity, relational bijections, exact integer physics/rollup arithmetic, and diagnostic completeness**. Python owns **parsing raw artifacts into untrusted raw facts** — and is assumed potentially buggy or gamed unless constrained by cryptographic hashes and Lean invariants.

---

## 2. The Four Separation Laws (Anti-Gaming Architecture)

Every hole found during our v3.1 Red-Team audit violated one of these four laws:

### Law 1: Physical Separation of Charter vs Manifest
- **`charter.json`** is frozen **before** looking at final solver/RKD outputs (ideally committed in git or pinned in CI via `--expected-charter-sha256`; its SHA-256 is embedded in every generated `.lean` certificate). It owns ALL thresholds, `geometryPolicy` (`volTolMm3`, `contactTolMm`), `artifactPolicies` (`extractMetrics`), `runAuditPolicies` (`singleLayerAuditKey`), and typed `requiredModes` (`physics | rkd | artifact`).
- **`manifest.json`** points ONLY to candidate artifact paths on disk (`.step`, `.dat/.out`, `ssot_package.json`, provenance manifests).
- **Never** embed `_observed` solver numbers inside a draft Charter (`eng-cert init` writes 3 separate files: `charter.draft.json`, `manifest.draft.json`, and `scan_report.json`).
- **Never** allow `manifest.json` to suppress defects or reinterpret numbers (`volTolMm3`, `contactTolMm`, `extractMetrics`, `singleLayerAuditKey`, `allowedCollisionPairs`, `precomputedCad`, `extraMetrics`, `cadHashOverride`, `includeSiblings`, `modeIndex` are all hard `ValueError` rejections). All exceptions (`allowedDetachedParts`, `allowedCollisions` with volume cap) live **strictly** in frozen `charter.json`.

### Law 2: Zero Auto-Stamped Provenance
- Never default an artifact's `cadHash` to the STEP file's hash (`default_cad_hash` auto-stamping destroys revision tracking).
- Every artifact must prove its own link to the live STEP SHA-256:
  - **Live meshed FEM run:** `mesh_manifest.json` emitted by the mesher+solver run, recording `step_sha256`, `inp_sha256` (plus `include_sha256s` for `*INCLUDE` files), AND `dat_sha256`. The extractor re-hashes live `.inp`, `*INCLUDE`s, AND `.dat` on disk; mixing a 700 N `.inp` with a 500 N `.dat` fails closed (`cadHash = ""`).
  - **Historical/external solver or DFM report:** explicit `provenance_manifest.json` verifying live `solver_sha256` (and `inp_sha256` for CCX) / `artifact_sha256` against `step_sha256`.
  - **RKD/ESKD package:** `source_artifacts.cad_step.sha256` inside `ssot_package.json`, re-hashed live against the STEP file on disk and validated by strict 64-hex `isValidSha256Hex` (missing files emit `""`, never a sentinel string like `"FILE_MISSING"`).
- Solver runs are identified by a **whole-bundle SHA-256** (`dat + inp + all *INCLUDEs + sta + log` for CalculiX; `out + err` for MAPDL). Missing `.inp`, `.sta`, or `.log` on CalculiX forces `runCompleted = false`.
- **3-Mesh GCI studies** must verify `cadHash`, completion, `0` errors, and matching `unitSystem` across **all three grids** (`fine`, `med`, `coarse`).

### Law 3: Consistent Unit Systems, Zero Free-Floating Multipliers
- Freeze `unitSystem` as a closed inductive enum (`SI_m_kg_s | MM_N_tonne_s | MM_N_kg_ms`) in `EngCert/Core/Units.lean` and lock each run with `Requirement.runUnitSystem`.
- Never let a manifest specify `massUnitToG: 1000000` or `stressUnitToKPa: 0.001` per run — a mis-scaled multiplier turns a 10× error into `GO`.
- Convert all floating-point measurements to conservative fixed-point integers at the boundary:
  - Upper-bounded hazards (stress, displacement, max temp, GCI %, collision volume) → **`math.ceil`**.
  - Lower-bounded margins (safety factor, bearing land, remaining wall, modal `f1`) → **`math.floor`**.

### Law 4: Exact Live Coupling (No Shadowing, No Ghost Modes)
- `allDistinctList` on `reqId`, `runId`, `studyId`, `packageId`, `artifactId`, and metric keys prevents duplicate-key shadowing.
- Static CAD bounds (`cadLowerBound` / `cadUpperBound`) return `coveredMode = none` and **cannot** satisfy `Charter.requiredModes`.
- Multi-material `submodelMassParity` resolves live OCCT part volumes with exact `[lo, hi]` milli-mm³ enclosures (`part_vol_milli_mm3:<partName>` / `total_volume_milli_mm3` first, cross-checked against `part_vol_mm3:<partName>` / `total_volume_mm3`, with `cad.totalVolumeMm3` used only as legacy fallback when neither key is present in `cad.measurements`) against frozen Charter densities `ρ_i` across all 4 conservative endpoint combinations, catching thin/wrong STEP swaps even if a mesh manifest were forged.
- **Upgrade note (`≤ v4.2 → v4.3 / Triad 1.0`):** STEP cache schema bumped to `engcert.step_evidence.v4.3` (invalidating old `v4.1` caches) and `MetricValue` now carries exact `[value, hiVal]` enclosures plus `*_milli_mm3` volume bounds. Before running `eng-cert verify`, re-extract any pre-`v4.3` saved `evidence.json` from the original source artifacts via `eng-cert audit --out-evidence ...` and pin the new `evidence_sha256`.

---

## 3. Step-by-Step Recipe: Building a Formal RKD / ESKD Verifier

### Step 3.1: Canonical Raw-Table Input (`ssot_package.json`)
Never pass a pre-digested `"ssot_status": "PASS"` report to Lean. Export the **raw tables** extracted from CAD, Specification (SP), Assembly Drawing (SB), and Schematic (E3/E4):

```json
{
  "schema": "engcert.rkd_ssot_package.v1",
  "declared_total_mass_kg": 51.9893,
  "cited_standards": ["GOST 33259-2015", "GOST 7798-70"],
  "source_artifacts": {
    "cad_step": {"path": "../cad/assembly.step", "sha256": "<64-hex>"},
    "sp_pdf":   {"path": "KTI2.000.000_SP.pdf",  "sha256": "<64-hex>"},
    "sb_pdf":   {"path": "KTI2.000.000_SB.pdf",  "sha256": "<64-hex>"},
    "e4_pdf":   {"path": "KTI2.000.000_E4.pdf",  "sha256": "<64-hex>"}
  },
  "cad_parts": [
    {"part_number": "KTI2.001.001", "qty": 1, "mass_each_kg": 4.210, "material": "12Kh18N10T"}
  ],
  "bom_items": [
    {"part_number": "KTI2.001.001", "balloon": "1", "qty": 1, "mass_each_kg": 4.210, "material": "12Kh18N10T", "cad_status": "modeled"},
    {"part_number": "LOCTITE-243",  "balloon": "9", "qty": 1, "mass_each_kg": 0.005, "material": "Methacrylate", "cad_status": "consumable"}
  ],
  "drawing_callouts": [
    {"balloon": "1", "part_number": "KTI2.001.001", "qty": 1, "material": "12Kh18N10T"},
    {"balloon": "9", "part_number": "LOCTITE-243",  "qty": 1, "material": "Methacrylate"}
  ],
  "schematic_designators": [
    {"designator": "TE1", "part_number": "KTI2-PT100"}
  ],
  "bom_designators": [
    {"designator": "TE1", "part_number": "KTI2-PT100"}
  ]
}
```

### Step 3.2: The `O(n)` Untrusted-Sort / Certified-Check Pattern in Lean 4
A naive Lean checker doing nested `∀ b ∈ bom, ∃ c ∈ cad, ...` is `O(n²)` in kernel reduction — on 125–500 BOM rows it will time out or blow recursion depth.

Use the **untrusted sort + certified linear scan** pattern implemented in [`EngCert/Core/RkdSsot.lean`](EngCert/Core/RkdSsot.lean):
1. **Python (`engcert/rkd_extractor.py`)** sorts `cad_parts` and `bom_items` by `part_number`, aligns `drawing_callouts` to `bom_items` by `balloon` (appending any unmatched/ghost callouts at the tail so Lean catches them!), and sorts `schematic_designators` & `bom_designators` by `designator`. Python also **live-rehashes every file** in `source_artifacts` on disk (`""` if absent — never `"FILE_MISSING"`).
2. **Lean 4 (`rkdCheckBool`)** verifies in **certified `O(n · L)` structural recursion** via a character-prefix trie (`StrTrie`, zero `List.mergeSort`, zero `ofReduceBool`):
   - `isStrictlySorted` on `bomItems.map partNumber` (proves both sortedness AND uniqueness in `O(n)`),
   - `StrTrie.allUnique` on `bomItems.map balloon` (`O(n · L)` regardless of order — scales cleanly to 500+ BOM rows without quadratic `whnf` timeouts),
   - `cadMatchesModeledBom`: pairwise equality of `cadParts` against `bomItems.filter (cadStatus == .modeled)` on `(partNumber, qty, massEachMg, material)`,
   - `calloutsMatchBom`: exact 1:1 pairwise equality of `bomItems` and `drawingCallouts` on `(balloon, partNumber, qty)` (+ `material` if `requireMaterialOnDraws`),
   - `desigsMatch` + `allDesigsInBom` (`StrTrie.ofList bomPns`): exact 1:1 bijection of `schematicDesigs ↔ bomDesigs` AND every referenced `partNumber` exists in `bomItems`,
   - Exact integer mg mass rollup (`∑ qty * massEachMg` vs `declaredTotalMassMg` and `modeledBomMassMg` vs `cadTotalMassMg` within `massRollupTolPermille`),
   - Every `sourceDigests` row satisfies `isValidSha256Hex expectedSha256 && expectedSha256 == actualSha256`,
   - Every `citedStandards` entry (union of top-level `cited_standards` and `bom_items[].standard_ref`) belongs to `RkdCharter.allowedStandards` (when `requireStandardsChecked = true` or `allowedStandards` is non-empty; if `requireStandardsChecked = true`, `allowedStandards` itself must be non-empty).
3. **Lean 4 Performance & Axiom Discipline:**
   - Use `set_option maxRecDepth 8192` and `set_option maxHeartbeats 400000` (pure resource bounds, **not** axioms) with an external subprocess timeout (`--lean-timeout`, returning `INDETERMINATE` exit `3` on expiry). On KTI2 Rev 3.4 (125 rows, 17 live digests), `decide` proves `QualifiedPackage` in **~4.2s** using only standard `[propext, Classical.choice, Quot.sound]`.
   - **Never** use `native_decide` (introduces `Lean.ofReduceBool` / `Lean.trustCompiler`, expanding the TCB to the compiler).
   - Always run `#print axioms certificate` and fail closed if `sorryAx`, `ofReduceBool`, or `trustCompiler` appears.

---

## 4. Extending `EngCert` to Any New Engineering Domain

To add a new formal module (e.g., **CryoDAQ Safety Interlocks**, **ASME VIII Pressure Vessel**, or **Optical Bench Tolerance Chain**):

1. **Create `EngCert/Core/<Domain>.lean`** (zero Mathlib, structural recursion only):
   - Define raw data structures (`structure ... deriving Repr, DecidableEq`).
   - Write a decidable soundness predicate `<Domain>Sound` and a diagnostic function `diagnose<Domain> : ... → List String`.
   - Prove at least one **non-trivial domain meta-theorem** (e.g., *"no interlock state machine can leave heater relay ON while vacuum is above `P_trip`"* or *"no flange bolt pattern fails minimum bearing land"*).
   - Prove **diagnostic soundness/completeness** (`diagnose<Domain> = [] ↔ <Domain>Sound`).
2. **Wire into `EngCert/Spec.lean`:**
   - Add one constructor to `inductive Requirement`,
   - Map `Requirement.id` and `Requirement.coveredMode` (`some mode`),
   - Add its case in `RequirementSatisfied`, `Decidable (RequirementSatisfied ...)`, and `describeReqFailure`.
   - Re-run `./bin/eng-cert check-spec`: if `diagnose_iff_qualified` still compiles with 0 `sorryAx`, your new requirement is guaranteed to be wired cleanly across both proof and diagnostics!
3. **Write a Fail-Closed Extractor (`engcert/<domain>_extractor.py`):**
   - Stream raw primary files (CSV, JSON, Gerber/BOM, PLC config, `.dat`/`.out`),
   - Record live SHA-256 digests and provenance links,
   - Never accept `"passed": true` booleans or unhashed overrides.
4. **Mirror in `bridge/python_gate.py` & Fuzz in `tests/test_logic_invariants.py`:**
   - Generate randomized valid bundles + systematic 1-mutation exploits; assert Lean 4 kernel verdict == Python oracle 100% on every seed and mutation.

---

## 5. Mandatory 12-Point Red-Team Checklist (Before Trusting Any Verifier)

Do not declare a new verifier "working" until you have written and passed an explicit sabotage test for every applicable attack below (see [`tests/test_redteam_regressions.py`](tests/test_redteam_regressions.py)):

| # | Attack Vector | Required Fail-Closed Behavior |
|---|---|---|
| 1 | **Unlinked artifact** (delete `meshManifestPath` / `provenanceManifestPath`) | `cadHash = ""` → `NO-GO` (zero `default_cad_hash` auto-stamping). |
| 2 | **Post-mesh deck tamper** (append 1 comment line to `.inp` after meshing) | `live inp_sha256 ≠ manifest inp_sha256` → `cadHash = ""` → `NO-GO`. |
| 3 | **Broken open-shell STEP** (delete 1 face from a solid box → `TopoDS_Shell`) | `invalid_solids ≥ 1` → `NO-GO` (never silently drop open shells). |
| 4 | **Multi-step solver gaming** (Step 1 prints `EALL` at 0 N; Step 2 prints 5 elements at load) | Coverage & peaks evaluated strictly on the **last active `*STEP`** → `NO-GO`. |
| 5 | **Silent output suppression** (`*EL PRINT, FREQUENCY=0`) | Treated as zero coverage → `NO-GO`. |
| 6 | **RF boundary set ordering** (print `N_ALL` first, `N_SUBSET` second) | Check boundary coverage strictly on the exact `NSET` extracted by `rx[-1]` → `NO-GO`. |
| 7 | **Missing solver `.log`** (delete CalculiX `.log` to hide `*ERROR`) | `runCompleted = false` → `NO-GO`. |
| 8 | **Negative buckling eigenvalue** (`-0.42` alongside `+8.50`) | `has_negative_buckling = 1` & `min_signed_buckling_sf_milli = -420` preserved → `NO-GO`. |
| 9 | **GCI gaming** (unbound fine SHA, `f1 = f2` tie, diverging `|e21| ≥ |e32|`, `r < 1.3`, wrong QoI) | Rejected directly inside Lean `GciMathSound` → `NO-GO`. |
| 10 | **RKD sabotage** (1-byte edit to BOM CSV/PDF on disk, ghost drawing balloon, orphan E4 tag, fabricated GOST code) | Rejected directly inside Lean `RkdPackageSound` → `NO-GO`. |
| 11 | **Geometry-mesh mismatch with forged manifest** (swap 10 mm STEP for 8 mm STEP and forge `step_sha256`) | Rejected by live OCCT `submodelMassParity` (`∑ V_i · ρ_i ≠ mesh_mass_g`) → `NO-GO`. |
| 12 | **Charter/manifest smuggling** (`precomputedCad`, `allowedCollisionPairs`, `extraMetrics`, `massUnitToG`, `modeIndex`, `__CONFIRM_FROM_TZ__`) | Immediate `ValueError` before Lean is even invoked. |

---

## 6. Honest Remaining TCB Boundaries (What Lean 4 Still Cannot Prove)

Formal verification shrinks the Trusted Computing Base — it never eliminates physical reality. Always disclose these remaining TCB layers to reviewers and management:

1. **Upstream PDF/Drawing → `ssot_package.json` fidelity:** `RkdSsot.lean` proves that the JSON tables are mutually consistent AND that every referenced PDF/CSV/STEP matches its live SHA-256 on disk. It does **not** OCR the PDF pixels inside Lean. *Mitigation:* generate SP/SB/E4 PDFs and `ssot_package.json` from the same CAD/SSOT build pipeline, or run an independent PDF table parser (`pdfplumber`/cross-check) to diff extracted rows against `ssot_package.json`.
2. **External geometry & PDE kernels:** OpenCASCADE (`freecadcmd`), `gmsh`, CalculiX, and Ansys MAPDL remain outside Lean's kernel. *Mitigation:* isolated `FREECAD_USER_HOME`, cross-solver parity (`CCX` vs `MAPDL`), analytical benchmark checks, and live `submodelMassParity` + GCI.
3. **Physical modeling assumptions vs hardware:** A `GO` verdict proves mathematical consistency against the frozen Charter and numerical convergence of the discrete model — **never** that the physical test stand matches idealized boundary conditions, contact conductance, outgassing, or sensor calibration. Hardware gates remain open until physical bench measurements exist.
