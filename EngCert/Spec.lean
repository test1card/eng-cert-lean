/-
  EngCert.Spec — Immutable, human-audited engineering qualification criteria.

  Covers the end-to-end chain:
    1. Charter (ТЗ / requirements & tolerances frozen BEFORE verification)
    2. CAD / Parts evidence (solids, collisions, fastener bearing & thread margins)
    3. FEM solver evidence (bound to CAD hash, load/mass/heat parity, mesh quality, margins)
    4. Drawing / BOM / Documentation evidence (bound to CAD hash, SSOT, callouts, clean tokens)

  Trust boundary (TCB):
    - Raw extraction from STEP / CalculiX / Ansys MAPDL / PDF is performed externally
      and recorded with file SHA-256 digests and line numbers.
    - Lean verifies that from the frozen Charter and extracted EvidencePackage,
      EVERY obligation holds with zero skipped modes, zero stale revisions, and zero `sorry`.

  All physical quantities use exact fixed-point integers (um, mN, g, mW, mHz, milli-SF, permille)
  to eliminate floating-point ambiguity inside proofs.
-/

namespace EngCert

/-- Stage 1: Frozen requirements & acceptance thresholds (ТЗ / Charter). -/
structure Charter where
  projectName        : String
  requiredModes      : List String
  loadTolPermille    : Nat     -- e.g. 10 = 1.0%
  massTolPermille    : Nat     -- e.g. 20 = 2.0%
  heatTolPermille    : Nat     -- e.g. 10 = 1.0%
  reqBucklingSFMilli : Nat     -- e.g. 5000 = 5.000x
  reqModalFreqMHz    : Nat     -- e.g. 100000 = 100.000 Hz
  minThreadMarginUm  : Int     -- e.g. 1500 = 1.500 mm clearance to blind-hole bottom
  deriving Repr, DecidableEq

/-- One operating-mode verification record (e.g. ambient_300K, cryo_4K, warmup_305K). -/
structure ModeCheck where
  mode   : String
  passed : Bool
  source : String
  deriving Repr, DecidableEq

/-- One spring-loaded or critical bolted joint extracted from CAD/tolerance check. -/
structure FastenerJoint where
  name                 : String
  washerODUm           : Int    -- supporting washer / shoulder OD (um)
  springODUm           : Int    -- disc spring / nut OD seated on washer (um)
  washerInnerOverlapUm : Int    -- worst-case radial land over clearance hole (um, must be > 0)
  threadMarginUm       : Int    -- clearance to blind-hole bottom (um)
  deriving Repr, DecidableEq

/-- Stage 2: CAD / Geometry evidence extracted from STEP / build123d / FreeCAD. -/
structure CadEvidence where
  cadHash           : String
  totalSolids       : Nat
  invalidSolids     : Nat
  staticCollisions  : Nat
  detachedFragments : Nat
  joints            : List FastenerJoint
  deriving Repr, DecidableEq

/-- Stage 3: One FEM solver run extracted from raw CalculiX (.dat) or Ansys MAPDL (.out). -/
structure FemRunEvidence where
  caseId             : String
  solver             : String
  artifactSha256     : String
  cadHash            : String  -- must match CadEvidence.cadHash!
  runCompleted       : Bool
  solverErrors       : Nat
  singleLayerWallPct : Nat     -- 0 = zero single-element wall regions
  expectedLoadMN     : Option Int
  measuredLoadMN     : Int
  cadRefMassG        : Option Int
  meshMassG          : Int
  expectedHeatMW     : Option Int
  measuredHeatMW     : Int
  deriving Repr, DecidableEq

/-- Stage 4: Drawings, BOM, and ESKD documentation SSOT evidence. -/
structure DocEvidence where
  cadHash                   : String  -- must match CadEvidence.cadHash!
  bomDiscrepancies          : Nat
  forbiddenTokens           : Nat
  calloutCoveragePct        : Nat
  sourceArtifactHashesValid : Bool
  deriving Repr, DecidableEq

/-- Complete evidence bundle emitted by artifact-first extractors. -/
structure EvidencePackage where
  cad                : CadEvidence
  modeChecks         : List ModeCheck
  femRuns            : List FemRunEvidence
  minBucklingSFMilli : Nat
  minModalFreqMHz    : Nat
  docs               : DocEvidence
  deriving Repr, DecidableEq

/-! ### Atomic engineering predicates (each decidable inside the Lean 4 kernel) -/

def relWithinPermille (measured expected : Int) (tolPermille : Nat) : Prop :=
  Int.natAbs (measured - expected) * 1000 ≤ tolPermille * Int.natAbs expected

instance (m e : Int) (t : Nat) : Decidable (relWithinPermille m e t) := by
  unfold relWithinPermille; infer_instance

def optRelWithin (measured : Int) (expected : Option Int) (tolPermille : Nat) : Prop :=
  match expected with
  | none     => True
  | some exp => relWithinPermille measured exp tolPermille

instance (m : Int) (e : Option Int) (t : Nat) : Decidable (optRelWithin m e t) := by
  cases e with
  | none     => unfold optRelWithin; infer_instance
  | some exp => unfold optRelWithin; infer_instance

def ModeCovered (checks : List ModeCheck) (m : String) : Prop :=
  ∃ ev ∈ checks, ev.mode = m ∧ ev.passed = true

instance (checks : List ModeCheck) (m : String) : Decidable (ModeCovered checks m) := by
  unfold ModeCovered; infer_instance

def JointSound (c : Charter) (j : FastenerJoint) : Prop :=
  j.washerODUm ≥ j.springODUm ∧
  j.washerInnerOverlapUm > 0 ∧
  j.threadMarginUm ≥ c.minThreadMarginUm

instance (c : Charter) (j : FastenerJoint) : Decidable (JointSound c j) := by
  unfold JointSound; infer_instance

def CadSound (c : Charter) (cad : CadEvidence) : Prop :=
  cad.totalSolids > 0 ∧
  cad.invalidSolids = 0 ∧
  cad.staticCollisions = 0 ∧
  cad.detachedFragments = 0 ∧
  (∀ j ∈ cad.joints, JointSound c j)

instance (c : Charter) (cad : CadEvidence) : Decidable (CadSound c cad) := by
  unfold CadSound; infer_instance

def FemRunSound (c : Charter) (cadHash : String) (f : FemRunEvidence) : Prop :=
  f.cadHash = cadHash ∧
  f.runCompleted = true ∧
  f.solverErrors = 0 ∧
  f.singleLayerWallPct = 0 ∧
  optRelWithin f.measuredLoadMN f.expectedLoadMN c.loadTolPermille ∧
  optRelWithin f.meshMassG f.cadRefMassG c.massTolPermille ∧
  optRelWithin f.measuredHeatMW f.expectedHeatMW c.heatTolPermille

instance (c : Charter) (h : String) (f : FemRunEvidence) : Decidable (FemRunSound c h f) := by
  unfold FemRunSound; infer_instance

def MarginsSound (c : Charter) (p : EvidencePackage) : Prop :=
  p.minBucklingSFMilli ≥ c.reqBucklingSFMilli ∧
  p.minModalFreqMHz ≥ c.reqModalFreqMHz

instance (c : Charter) (p : EvidencePackage) : Decidable (MarginsSound c p) := by
  unfold MarginsSound; infer_instance

def DocsSound (cadHash : String) (d : DocEvidence) : Prop :=
  d.cadHash = cadHash ∧
  d.bomDiscrepancies = 0 ∧
  d.forbiddenTokens = 0 ∧
  d.calloutCoveragePct = 100 ∧
  d.sourceArtifactHashesValid = true

instance (h : String) (d : DocEvidence) : Decidable (DocsSound h d) := by
  unfold DocsSound; infer_instance

/--
  MASTER QUALIFICATION PROPOSITION:
  A package cannot claim QUALIFIED unless all 5 end-to-end pillars hold simultaneously.
-/
def QualifiedPackage (c : Charter) (p : EvidencePackage) : Prop :=
  (∀ m ∈ c.requiredModes, ModeCovered p.modeChecks m) ∧
  CadSound c p.cad ∧
  p.femRuns ≠ [] ∧
  (∀ f ∈ p.femRuns, FemRunSound c p.cad.cadHash f) ∧
  MarginsSound c p ∧
  DocsSound p.cad.cadHash p.docs

instance (c : Charter) (p : EvidencePackage) : Decidable (QualifiedPackage c p) := by
  unfold QualifiedPackage; infer_instance

/-! ### Universal meta-theorems (proved once for ALL possible charters & packages) -/

/-- No required operating mode can be dropped from a qualified package. -/
theorem qualified_covers_every_mode (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (m : String) (hm : m ∈ c.requiredModes) :
    ∃ ev ∈ p.modeChecks, ev.mode = m ∧ ev.passed = true :=
  h.1 m hm

/-- Every FEM run in a qualified package is cryptographically bound to the same CAD hash as the docs. -/
theorem qualified_unifies_fem_and_doc_revision (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (f : FemRunEvidence) (hf : f ∈ p.femRuns) :
    f.cadHash = p.docs.cadHash := by
  have hfem : f.cadHash = p.cad.cadHash := (h.2.2.2.1 f hf).1
  have hdoc : p.docs.cadHash = p.cad.cadHash := h.2.2.2.2.2.1
  exact hfem.trans hdoc.symm

/-- No spring/washer overhang or clearance-hole drop can exist in any qualified package. -/
theorem qualified_prevents_washer_overhang (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (j : FastenerJoint) (hj : j ∈ p.cad.joints) :
    j.washerODUm ≥ j.springODUm ∧ j.washerInnerOverlapUm > 0 := by
  have hj_sound := h.2.1.2.2.2.2 j hj
  exact ⟨hj_sound.1, hj_sound.2.1⟩

/-! ### Human-readable diagnostic report for withheld packages -/

def diagnosePackage (c : Charter) (p : EvidencePackage) : List String :=
  let modeErrs := c.requiredModes.filterMap fun m =>
    if decide (ModeCovered p.modeChecks m) then none
    else some s!"[MODE] Required operating mode missing or failed: {m}"
  let cadErrs :=
    (if p.cad.invalidSolids = 0 then [] else [s!"[CAD] invalidSolids={p.cad.invalidSolids}"]) ++
    (if p.cad.staticCollisions = 0 then [] else [s!"[CAD] staticCollisions={p.cad.staticCollisions}"]) ++
    (if p.cad.detachedFragments = 0 then [] else [s!"[CAD] detachedFragments={p.cad.detachedFragments}"]) ++
    (p.cad.joints.filterMap fun j =>
      if decide (JointSound c j) then none
      else some s!"[CAD/JOINT] {j.name}: washerOD={j.washerODUm}um vs springOD={j.springODUm}um, overlap={j.washerInnerOverlapUm}um, threadMargin={j.threadMarginUm}um")
  let femErrs :=
    (if p.femRuns.isEmpty then ["[FEM] No solver runs provided"] else []) ++
    (p.femRuns.filterMap fun f =>
      if decide (FemRunSound c p.cad.cadHash f) then none
      else some s!"[FEM] {f.caseId} ({f.solver}): cadHashMatch={f.cadHash == p.cad.cadHash}, completed={f.runCompleted}, errs={f.solverErrors}, singleLayer={f.singleLayerWallPct}%, load={f.measuredLoadMN}/{f.expectedLoadMN}, mass={f.meshMassG}/{f.cadRefMassG}, heat={f.measuredHeatMW}/{f.expectedHeatMW}")
  let marginErrs :=
    (if p.minBucklingSFMilli ≥ c.reqBucklingSFMilli then []
     else [s!"[MARGIN] bucklingSF={p.minBucklingSFMilli}m < req {c.reqBucklingSFMilli}m"]) ++
    (if p.minModalFreqMHz ≥ c.reqModalFreqMHz then []
     else [s!"[MARGIN] modalFreq={p.minModalFreqMHz}mHz < req {c.reqModalFreqMHz}mHz"])
  let docErrs :=
    if decide (DocsSound p.cad.cadHash p.docs) then []
    else [s!"[DOC] cadHashMatch={p.docs.cadHash == p.cad.cadHash}, bomDisc={p.docs.bomDiscrepancies}, forbidden={p.docs.forbiddenTokens}, callouts={p.docs.calloutCoveragePct}%, hashesValid={p.docs.sourceArtifactHashesValid}"]
  modeErrs ++ cadErrs ++ femErrs ++ marginErrs ++ docErrs

end EngCert
