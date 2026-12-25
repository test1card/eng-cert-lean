---
name: formal-rkd-verifier
description: Design, implement, and Red-Team formal Lean 4 + artifact-first Python verifiers for RKD/ESKD documentation packages (SP, SB, E3/E4, mass rollups, standards) and CAD/FEM engineering packages using the hardened eng-cert-lean v4 architecture. Use when building a new domain verifier, extending EngCert/Core, auditing an existing engineering verifier for TCB backdoors, or turning project TZ requirements into a frozen Charter + manifest.
---

# Formal RKD & Engineering Verifier Playbook (`eng-cert-lean` v4)

Follow this workflow whenever creating or auditing a formal verifier for RKD/ESKD or engineering packages.

## 1. Gate: Avoid Proof Theater
Before writing Lean 4 code, split the work cleanly:
- **Put in Lean 4:** cross-artifact revision unity (`cadHash`), relational bijections (CAD ↔ SP/BOM ↔ SB callouts ↔ E3/E4 designators), exact integer rollups (`∑ qty * massEachMg`, `∑ V_i * ρ_i`), closed `UnitSystem` enums, raw-data GCI monotonicity/refinement checks, and diagnostic completeness (`diagnose = [] ↔ Qualified`).
- **Keep in isolated Python extractors:** OpenCASCADE STEP audits, FEM solver streaming, raw-table RKD extraction, and live SHA-256 hashing.
- **Forbidden:** passing Python `"status": "PASS"` booleans to Lean and pretending Lean verified the domain. Always pass **raw tables and raw numbers**.

## 2. Enforce the Four Separation Laws
1. **Separate `charter.json` from `manifest.json`.**
   - `charter.json`: frozen targets, tolerances, `UnitSystem`, `requiredModes`, `allowedDetachedParts`, `allowedCollisions` (with `maxVolumeMilliMm3`), `RkdCharter`. Hash `charter.json` into the emitted `.lean` certificate.
   - `manifest.json`: paths to raw STEP, solver outputs, `ssot_package.json`, and provenance manifests ONLY.
   - Draft scanners (`eng-cert init`) MUST emit `charter.draft.json` with `__CONFIRM_FROM_TZ__` sentinels and ZERO `_observed` values.
2. **Never auto-stamp `cadHash`.**
   - Require `meshManifestPath` (verifying live `inp_sha256` against `.inp` on disk), `provenanceManifestPath` (verifying live `solver_sha256`/`artifact_sha256`), or `source_artifacts.cad_step.sha256` inside `ssot_package.json`. Missing or mismatched link → `cadHash = ""` → fail closed.
3. **No unverified manifest backdoors.**
   - Hard-reject (`ValueError`): `precomputedCad`, `allowedCollisionPairs`, `geometry.measurements`, `extraMetrics`, fileless `artifacts`, `cadHashOverride`, `includeSiblings=false`, `modeIndex`, free-floating unit multipliers (`massUnitToG`, etc.).
4. **Conservative integer rounding at the Python → Lean boundary.**
   - Hazards / upper bounds (stress, displacement, GCI %, collision volume) → `math.ceil`.
   - Margins / lower bounds (safety factor, bearing land, `mode_1_mHz`) → `math.floor`.

## 3. Lean 4 Engineering Rules (Fast & Axiom-Clean)
- **Zero Mathlib, zero `sorryAx`, zero `native_decide` / `ofReduceBool`.**
- Audit every theorem with `#print axioms`; allow ONLY subsets of `{propext, Classical.choice, Quot.sound}`.
- For large RKD/BOM tables (`100–500` rows), use **untrusted Python sort + certified `O(n)` structural recursion in Lean** (never `List.mergeSort` in `decide`, never `O(n²)` nested loops). Add `set_option maxRecDepth 4096` (pure resource limit, not an axiom).
- Every new `EngCert/Core/<Domain>.lean` module MUST include:
  1. Decidable soundness predicate (`<Domain>Sound`),
  2. Human-readable `diagnose<Domain>`,
  3. At least one universal meta-theorem proving a real anti-gaming invariant,
  4. Preservation of `diagnose_iff_qualified : diagnosePackage c p = [] ↔ QualifiedPackage c p`.

## 4. Mandatory Red-Team Verification Before Delivery
Before declaring any new verifier ready, write and pass sabotage tests proving each attack returns `NO-GO` or `ValueError`:
1. Delete provenance manifest (`cadHash = ""`).
2. Modify 1 byte of `.inp` after meshing (`inp_sha256` mismatch).
3. Feed an unclosed `TopoDS_Shell` STEP (`invalid_solids ≥ 1`).
4. Multi-step `.inp` gaming, `FREQUENCY=0`, RF set ordering, missing `.log`, negative buckling factor.
5. GCI tie (`f1 = f2`), diverging grids (`|e21| ≥ |e32|`), `r < 1.3`, unbound `fineBundleSha256`.
6. RKD 1-byte tamper of a source PDF/CSV on disk, ghost drawing callout, BOM qty mismatch, orphan E4 designator, fabricated standard code.
7. Randomized Lean-vs-Python differential fuzzer confirming 100% verdict agreement.

## 5. Honest TCB Disclosure
Always state explicitly in the final report what remains outside the Lean kernel (PDF-to-JSON extraction fidelity, OCCT/gmsh/solver binaries, and physical hardware validation gates). Simulation and formal consistency never close a physical hardware gate.
