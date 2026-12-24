# Handoff Context: `eng-cert-lean` in the `FEMis` + `MechDfX` Ecosystem

This document transfers full engineering, architectural, and historical context from the origin BB thread (`@thread:thr_q3adifgbqj` in `femis-skill`) so work continues seamlessly here.

## 1. Strategic Vision (What We Are Building)
Combining two mutually reinforcing shifts across CAD/CAE/documentation workflows:

1. **Artifact-First Engineering (eliminate bureaucracy from the engineer's UX without losing verifiability):**
   - Start directly from real engineering artifacts: **STEP** (`--list-parts`, `--export-mass-props`), existing **CSV BOM**, **drawings/ESKD**, and **raw solver outputs** (CalculiX `.dat/.sta/.log/.inp`, Ansys MAPDL `.out/.err`).
   - Preserve exact provenance (`file path + SHA-256 + line number`) for every extracted fact.
   - The agent proposes the verification plan from context; the engineer confirms **only ambiguous/unextractable physical intent** (assembly sequence, operating modes, real loads, QoI acceptance thresholds). Never present assumptions as measurements.
   - Single-task entrypoints (don't run 7 suites to check one clearance); short actionable output (part, coordinates, numbers, fix) while saving raw JSON/logs separately.
   - Benchmark criterion: compare old vs new process on Rev A/B (prep time, manual field count, defects caught), then validate on an unseen assembly.

2. **End-to-End Lean 4 Proof-Carrying Engineering (`1. Постановка → 2. Геометрия/детали → 3. Расчёты → 4. Чертежи/документация`):**
   - Replace hand-written `"status": "PASS"` claims with a machine-checked Lean 4 certificate `QualifiedPackage charter evidence` backed by a small, immutable, human-audited criteria library (`EngCert/Spec.lean`, zero Mathlib, sub-second build, **0 axioms / 0 `sorry`**).
   - **Real mathematical strength (de Bruijn / asymmetric audit):** the human audits only the compact criteria specification (`EngCert/Spec.lean`) and `#print axioms` — never thousands of lines of agent-written verification glue. Universal meta-theorems prove properties across *all possible packages* (`qualified_covers_every_mode`, `qualified_unifies_fem_and_doc_revision`, `qualified_prevents_washer_overhang`).
   - **Honest trust boundary (TCB):** Lean does NOT parse `.step`, `.dat`, `.out`, or `.pdf` directly. Fail-closed deterministic extractors (`FEMis/scripts/extract_solver.py`, STEP/BOM parsers) are the prerequisite bridge feeding Lean.

## 2. Ecosystem & Strict Ownership Boundaries
- **`/home/vladimir/projects/eng-cert-lean`** — **THIS repo** (Lean `4.37.1` / Lake `5.0.0` installed in `~/.elan/bin`). Currently at initial commit, `6/6` tests passing, `0` axioms.
- **`/home/vladimir/projects/femis-skill/repo`** — Vladimir's `FEMis` CAE playbook (`origin/main` at commit `378f33e`, `132` tests passing across Python 3.10–3.13, `SKILL.md` = 213 lines, zero-dependency `stdlib` core). Already includes:
  - `scripts/extract_solver.py` — streaming CalculiX + Ansys MAPDL raw-file extractor with SHA-256 + line provenance + built-in audit checks;
  - `scripts/units_check.py` — `thermal_bounds_check`, `load_parity_check`, `model_parity_check`, `equilibrium_check`, `table_range_check`;
  - `scripts/gci.py`, `scripts/run_manifest_template.json`.
  - **Rule:** Keep `FEMis` core zero-dependency (do NOT drag Lean/`elan` into `femis-skill` core).
- **`/home/vladimir/projects/mechdfx-skill`** — **READ-ONLY / EXTERNAL OWNER!** Do **NOT** edit files there. Reference only. Full Carbon audit and `v0.4.0` handoff for its owner already exist at:
  - `/home/vladimir/.bb/thread-storage/thr_q3adifgbqj/HANDOFF_MECHDFX_OWNER_V040.md`
  - `/home/vladimir/.bb/thread-storage/thr_q3adifgbqj/carbon_audit_mechdfx.md`
- **`/home/vladimir/projects/femis-skill/cryo-k-meter-v2`** — real battle-tested `КТИ2.000.000` cryostat artifacts (Rev 2 broken historical files + Rev 3.4 `7/7 GO` 805-solid STEP, CalculiX & MAPDL 2026 R1 raw outputs, 76-page ESKD PDF, BOM, SSOT JSON).

## 3. Real Historical Defects from KTI2 That Motivated This Architecture
Every check currently in `EngCert/Spec.lean` came directly from real P0 failures caught during the 7-reviewer KTI2 Rev 2 → Rev 3.4 campaign:
- **Dropped operating mode:** cold mode (`cryo_4K_70K`) silently omitted while flat operating check returned PASS.
- **Missing load patch:** Rev 2 vessel static run (`vessel_fine_static.dat`) carried `776.73 N` vs target `1286.3 N` (`39.6%` error) while global `F + R = 0` still held.
- **Stale CAD ↔ FEM ↔ Doc revision:** Stage 2 modal run (`5.789 / 5.984 kg`) reused after CAD changed to `6.395 kg`; drawing/BOM lagged CAD edits.
- **Detached CAD fragments:** 4 M8 lifting ears detached by `0.587 mm` gap (parts broke into 3 solids).
- **Fastener bearing / spring overhang:** `DIN 2093 A10` (`OD 10.0`) on `DIN 125 A 4.3` (`OD 9.0`) and `A8` (`OD 8.0`) on smooth spacer `OD 6.4` hung over air / dropped into clearance hole.
- **Single-layer thin-wall mesh:** 1-element-through-wall TET10 regions on Rev 2 vessel & thin-walled cup.
- **Documentation SSOT failures:** fabricated `GOST 12172-85`, `14` BOM discrepancies, missing drawing callouts, self-consistent single-array JSON hiding real PDF/STEP divergence.

## 4. Current State of `eng-cert-lean`
- `EngCert/Spec.lean` (213 lines): Charter + CAD/Fasteners + FEM + Docs predicates, `Decidable (QualifiedPackage c p)`, 3 universal zero-axiom meta-theorems, `diagnosePackage`.
- `bin/eng-cert`: generic CLI (`check-spec`, `verify --charter ... --evidence ... [--out-cert ...] [--json]`), exits `0` (`QUALIFIED`, 0 axioms) or `2` (`WITHHELD`, kernel-proved refutation + exact open obligations).
- Validated on 2 independent assemblies:
  1. **KTI2.000.000** (`evidence/kti2_rev2.json` WITHHELD 8 obligations vs `evidence/kti2_rev34.json` QUALIFIED in `0.13s`).
  2. **Unseen HX-200 Pressure Nozzle Flange** (`examples/hx200_flange/hx200_draft_a.json` WITHHELD 5 obligations vs `hx200_rev_b.json` QUALIFIED in `0.12s`).
- `tests/test_cli.py`: `6/6` passed (`1.29s`).

## 5. Working Constraints
- Follow `/home/vladimir/.gemini/config/rules/vladimir-critical-contract.md` strictly (no sycophancy, worst physical case, honesty about TCB and classical baselines).
- **Do NOT use ChatGPT / Codex** (user quota constraint).
- **Do NOT edit `/home/vladimir/projects/mechdfx-skill`**.
