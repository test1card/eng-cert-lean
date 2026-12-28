/-
  EngCert.Spec (v4.3 / Triad 1.0) — Hardened, modular engineering & RKD qualification kernel in Lean 4.

  Triad 1.0 capabilities (0 sorryAx, 0 ofReduceBool, standard Lean axioms only):
    1. External check CONTENT verification (`triad_envelope.v1`): `ownerTool`, `toolVersion`,
       `scope` (`check_type`), `envelopeStatusOk`, `checkedItems`, `skippedChecks`,
       `hasAgentAssumption`, and `CheckStatus` (including `qualified` vs `diagnostic`) are
       extracted from the report JSON on disk — NEVER trusted from `manifest.json`.
    2. 3-valued interval qualification (`intervalUpperBound`, `intervalLowerBound`) with typed
       `UncertaintyKind` and `ProvenanceKind` (`agent_assumption` strictly blocked).
    3. Cross-disciplinary Working Clearance proof (`workingClearance`, `working_clearance.v1`)
       combining `MechDfX` CAD/tolerance stack + `FEMis` thermal/mechanical deformation & uncertainty.
    4. First-class kernel-proved `PackageIndeterminate` (distinct from `QualifiedPackage` and
       hard `REFUTED` violations), with universal theorem `package_indeterminate_implies_not_qualified`.
    5. Formal diagnostic completeness preserved: `diagnose_iff_qualified : diagnosePackage c p = [] ↔ QualifiedPackage c p`.
-/
import EngCert.Core.Units
import EngCert.Core.Physics
import EngCert.Core.Intervals
import EngCert.Core.RkdSsot

namespace EngCert

open EngCert.Core

structure MetricValue where
  key   : String
  value : Int
  hiVal : Int := value  -- exact upper integer enclosure (hiVal ≥ value); equals `value` for exact integers
  deriving Repr, DecidableEq

/-- Category of a required operating/verification mode frozen in the Charter. -/
inductive ModeKind where
  | physics   -- MUST be backed by a physical FEM/interval/clearance requirement (NOT runUnitSystem / rkd / artifact!)
  | rkd       -- MUST be backed by an `rkdPackage` requirement
  | artifact  -- MUST be backed by an `artifactBound`, `rkdPackage`, or `externalCheckPassed` requirement
  deriving Repr, DecidableEq

structure ModeSpec where
  name : String
  kind : ModeKind
  deriving Repr, DecidableEq

/-- Explicit Charter authorization for an expected geometric interference (e.g. thread / O-ring squeeze). -/
structure AllowedCollision where
  partA             : String
  partB             : String
  maxVolumeMilliMm3 : Nat   -- conservative upper bound in 0.001 mm^3 (e.g. 5000 = 5.000 mm^3)
  deriving Repr, DecidableEq

/-- Raw collision reported by OpenCASCADE (`volumeMilliMm3` = ceil(volume_mm3 * 1000)). -/
structure CollisionRecord where
  partA          : String
  partB          : String
  volumeMilliMm3 : Nat
  deriving Repr, DecidableEq

/-- Canonical tool report status emitted by external deterministic checkers (`MechDfX` / `FEMis`). -/
inductive CheckStatus where
  | pass
  | qualified
  | diagnostic
  | warn
  | fail
  | inconclusive
  | usageError
  deriving Repr, DecidableEq

/-- Content-verified external check record extracted directly from the report JSON's `triad_envelope.v1`. -/
structure ExternalCheckRecord where
  checkId            : String
  ownerTool          : String    -- parsed from report `triad_envelope.tool` (NEVER manifest!)
  toolVersion        : String    -- parsed from report `triad_envelope.tool_version`
  scope              : String    -- parsed from report `triad_envelope.check_type` (NEVER manifest!)
  revision           : String := ""
  inputSha256        : String    -- valid 64-hex SHA-256 of checked input (cross-checked with envelope)
  reportSha256       : String    -- valid 64-hex SHA-256 of the tool's raw JSON report on disk
  cadHash            : String    -- verified STEP SHA-256
  modesChecked       : List String := []
  checkedItems       : List String := []
  skippedChecks      : List String := []
  openLimitations    : List String := []
  envelopeStatusOk   : Bool := true   -- `schema == "triad_envelope.v1"` && top-level `status` == envelope `status`
  hasAgentAssumption : Bool := false  -- true if report contains unconfirmed `agent_assumption` provenance
  status             : CheckStatus
  deriving Repr, DecidableEq

/-- Domain-independent engineering & RKD requirement frozen in the Charter. -/
inductive Requirement where
  | runParity           (reqId mode runId metric : String) (target : Int) (absTol : Nat) (relTolPermille : Nat)
  | runLowerBound       (reqId mode runId metric : String) (minVal : Int)
  | runUpperBound       (reqId mode runId metric : String) (maxVal : Int)
  | runUnitSystem       (reqId mode runId : String) (expectedUnits : UnitSystem)
  | submodelMassParity  (reqId mode runId : String) (parts : List PartMaterial) (tolPermille : Nat)
  | crossSolver         (reqId mode runA runB metric : String) (absTol : Nat) (relTolPermille : Nat)
  | gciConverged        (reqId mode studyId targetRunId qoiKey : String) (formalOrderMilli maxGciPermille : Nat) (allowMarginal : Bool)
  | intervalUpperBound  (reqId mode runId metric : String) (limit : Int) (allowedKinds : List UncertaintyKind)
  | intervalLowerBound  (reqId mode runId metric : String) (limit : Int) (allowedKinds : List UncertaintyKind)
  | workingClearance    (reqId mode clearanceId solverRunId : String)
      (expectedGroupA expectedGroupB : List String)
      (gReqUm : Int) (allowedKinds : List UncertaintyKind)
      (gciStudyId : String := "")
      (expectedNsetA : String := "")
      (expectedNsetB : String := "")
      (expectedClosureMode : String := "")
      (expectedDirection : String := "")
      (expectedDirVec : RatVec3 := {})
  | cadLowerBound       (reqId metric : String) (minVal : Int)
  | cadUpperBound       (reqId metric : String) (maxVal : Int)
  | rkdPackage          (reqId mode packageId : String) (rkdCharter : RkdCharter)
  | artifactBound       (reqId mode artifactId metric : String) (minVal maxVal : Int)
  | externalCheckPassed (reqId mode checkId expectedOwner expectedScope : String) (allowWarn : Bool)
      (requiredItems : List String) (allowedSkipped : List String)
      (boundRkdPackageId : String := "")
  deriving Repr, DecidableEq

def Requirement.id : Requirement → String
  | .runParity id ..           => id
  | .runLowerBound id ..       => id
  | .runUpperBound id ..       => id
  | .runUnitSystem id ..       => id
  | .submodelMassParity id ..  => id
  | .crossSolver id ..         => id
  | .gciConverged id ..        => id
  | .intervalUpperBound id ..  => id
  | .intervalLowerBound id ..  => id
  | .workingClearance id ..    => id
  | .cadLowerBound id ..       => id
  | .cadUpperBound id ..       => id
  | .rkdPackage id ..          => id
  | .artifactBound id ..       => id
  | .externalCheckPassed id .. => id

/-- Check whether requirement `r` is allowed to cover a required `ModeSpec`.
    `runUnitSystem` and `cad*Bound` cover NOTHING; a `.physics` mode can ONLY be covered
    by a physical FEM / interval / working-clearance requirement! -/
def Requirement.coversMode (ms : ModeSpec) : Requirement → Prop
  | .runParity _ m ..           => ms.name = m ∧ ms.kind = .physics
  | .runLowerBound _ m ..       => ms.name = m ∧ ms.kind = .physics
  | .runUpperBound _ m ..       => ms.name = m ∧ ms.kind = .physics
  | .submodelMassParity _ m ..  => ms.name = m ∧ ms.kind = .physics
  | .crossSolver _ m ..         => ms.name = m ∧ ms.kind = .physics
  | .gciConverged _ m ..        => ms.name = m ∧ ms.kind = .physics
  | .intervalUpperBound _ m ..  => ms.name = m ∧ ms.kind = .physics
  | .intervalLowerBound _ m ..  => ms.name = m ∧ ms.kind = .physics
  | .workingClearance _ m ..    => ms.name = m ∧ ms.kind = .physics
  | .runUnitSystem ..           => False
  | .cadLowerBound ..           => False
  | .cadUpperBound ..           => False
  | .rkdPackage _ m ..          => ms.name = m ∧ (ms.kind = .rkd ∨ ms.kind = .artifact)
  | .artifactBound _ m ..       => ms.name = m ∧ ms.kind = .artifact
  | .externalCheckPassed _ m .. => ms.name = m ∧ ms.kind = .artifact

instance (ms : ModeSpec) (r : Requirement) : Decidable (r.coversMode ms) := by
  cases r <;> (unfold Requirement.coversMode; infer_instance)

/-- Addendum 1.2.1 §A4: Normalized VCRM criterion operator checked directly inside the Lean 4 kernel. -/
inductive VcrmOp where
  | le
  | lt
  | ge
  | gt
  | eq
  | within
  | nonNumeric
  | unsupported
  deriving Repr, DecidableEq

/-- Triad 1.2 §1 + Addendum 1.2.1 §A4: Stage-aware VCRM entry mirrored from `triadRequirements` into the Lean Charter.
    Every mandatory (non-excluded) entry MUST be semantically implied by its bound executable Lean
    `Requirement`(s) (matching mode, target object, compatible metric, and equal-or-tighter operator/bound)
    AND MUST have `importedAnalysisFailed = false` and `experimentalFailed = false`. Excluded entries MUST
    provide a non-blank `exclusionReason`. -/
structure VcrmEntry where
  reqId                  : String
  mode                   : String
  stage                  : String := "analysis"
  excluded               : Bool := false
  exclusionReason        : String := ""
  importedAnalysisFailed : Bool := false
  experimentalFailed     : Bool := false
  criterionMetric        : String := ""
  criterionOp            : VcrmOp := .nonNumeric
  criterionLimitNum      : Int := 0
  criterionLimitDen      : Nat := 1
  criterionTolNum        : Nat := 0
  criterionTolDen        : Nat := 1
  ownerTool              : String := ""
  targetObject           : String := ""
  deriving Repr, DecidableEq

/-- True iff Charter `Requirement r` is bound to VCRM ID `vcrmId` (direct ID match or explicit `vcrmBindings`). -/
def reqCoversVcrmId (bindings : List (String × List String)) (r : Requirement) (vcrmId : String) : Bool :=
  r.id == vcrmId ||
  bindings.any (fun p => p.1 == r.id && p.2.contains vcrmId)

/-- Helper: extract solver `(mode, runId)` from a solver-run Charter requirement. -/
def reqModeRunOpt : Requirement → Option (String × String)
  | .runParity _ m rid _ _ _ _
  | .runLowerBound _ m rid _ _
  | .runUpperBound _ m rid _ _
  | .runUnitSystem _ m rid _
  | .submodelMassParity _ m rid _ _
  | .intervalUpperBound _ m rid _ _ _
  | .intervalLowerBound _ m rid _ _ _
  | .gciConverged _ m _ rid _ _ _ _ => some (m, rid)
  | _ => none

/-- Helper: extract `(mode, clearanceId)` from a workingClearance Charter requirement. -/
def reqModeWcOpt : Requirement → Option (String × String)
  | .workingClearance _ m cid _ _ _ _ _ _ _ _ _ _ _ => some (m, cid)
  | _ => none

/-- Helper: extract `(mode, packageId)` from an rkdPackage Charter requirement. -/
def reqModeRkdOpt : Requirement → Option (String × String)
  | .rkdPackage _ m pid _ => some (m, pid)
  | _ => none

/-- Helper: extract `(mode, artifactId)` from an artifactBound Charter requirement. -/
def reqModeArtOpt : Requirement → Option (String × String)
  | .artifactBound _ m aid _ _ _ => some (m, aid)
  | _ => none

/-- Helper: extract `(mode, checkId)` from an externalCheckPassed Charter requirement. -/
def reqModeExtOpt : Requirement → Option (String × String)
  | .externalCheckPassed _ m cid _ _ _ _ _ _ => some (m, cid)
  | _ => none

/-- True iff `Requirement r` checks a compatible mode and metric for `VcrmEntry e` (forbids smuggling
    wrong-mode, `unsupported`, or `runUnitSystem` predicates into `coversVcrmIds`). -/
def reqCompatibleWithVcrm (r : Requirement) (e : VcrmEntry) : Bool :=
  if e.criterionOp == .unsupported then false
  else match r with
  | .runUpperBound _ m _ met _
  | .runLowerBound _ m _ met _
  | .runParity _ m _ met _ _ _
  | .intervalUpperBound _ m _ met _ _
  | .intervalLowerBound _ m _ met _ _
  | .artifactBound _ m _ met _ _ =>
      e.criterionOp != .nonNumeric && m == e.mode && met == e.criterionMetric
  | .cadUpperBound _ met _
  | .cadLowerBound _ met _ =>
      e.criterionOp != .nonNumeric && met == e.criterionMetric
  | .workingClearance _ m _ _ _ _ _ _ _ _ _ _ _ _ =>
      e.criterionOp != .nonNumeric && m == e.mode && e.criterionMetric == "g_work_min_um"
  | .gciConverged _ m _ _ _ _ _ _ =>
      e.criterionOp != .nonNumeric && m == e.mode && e.criterionMetric == "gci_fine_ratio"
  | .rkdPackage _ m _ _ =>
      e.criterionOp == .nonNumeric && m == e.mode && e.ownerTool == "mechdfx"
  | .externalCheckPassed _ m _ owner scope _ _ _ _ =>
      e.criterionOp == .nonNumeric &&
      owner == e.ownerTool &&
      (m == e.mode || scope == "ssot_bom" || scope == "dfm_inspection" || scope == "tolerance_bearing")
  | .runUnitSystem _ _ _ _ => false
  | .submodelMassParity _ _ _ _ _ => false
  | .crossSolver _ _ _ _ _ _ _ => false

/-- True iff `r` proves a lower bound `x >= L - T` (for `eq`/`within`, or `>= L` / `> L`) compatible with `e`. -/
def reqImpliesLowerForVcrm (r : Requirement) (e : VcrmEntry) : Bool :=
  if !reqCompatibleWithVcrm r e || e.criterionLimitDen == 0 || e.criterionTolDen == 0 then false
  else
    let lDen : Int := Int.ofNat e.criterionLimitDen
    let tDen : Int := Int.ofNat e.criterionTolDen
    let tolScaled : Int := if e.criterionOp == .within then Int.ofNat e.criterionTolNum * lDen else 0
    let lowNum : Int := e.criterionLimitNum * tDen - tolScaled
    let lowDen : Int := lDen * tDen
    match r with
    | .runLowerBound _ _ _ _ minVal
    | .cadLowerBound _ _ minVal
    | .intervalLowerBound _ _ _ _ minVal _
    | .workingClearance _ _ _ _ _ _ minVal _ _ _ _ _ _ _ =>
        match e.criterionOp with
        | .gt => decide (minVal * lDen > e.criterionLimitNum)
        | .ge | .eq | .within => decide (minVal * lowDen ≥ lowNum)
        | _ => false
    | .artifactBound _ _ _ _ lo hi =>
        if lo > hi then false
        else match e.criterionOp with
        | .gt => decide (lo * lDen > e.criterionLimitNum)
        | .ge | .eq | .within => decide (lo * lowDen ≥ lowNum)
        | _ => false
    | .runParity _ _ _ _ target absTol relTol =>
        let wNum : Int := Int.ofNat (Nat.max (absTol * 1000) (Int.natAbs target * relTol))
        let rLow : Int := target * 1000 - wNum
        match e.criterionOp with
        | .gt => decide (rLow * lDen > e.criterionLimitNum * 1000)
        | .ge | .eq | .within => decide (rLow * lowDen ≥ lowNum * 1000)
        | _ => false
    | _ => false

/-- True iff `r` proves an upper bound `x <= L + T` (for `eq`/`within`, or `<= L` / `< L`) compatible with `e`. -/
def reqImpliesUpperForVcrm (r : Requirement) (e : VcrmEntry) : Bool :=
  if !reqCompatibleWithVcrm r e || e.criterionLimitDen == 0 || e.criterionTolDen == 0 then false
  else
    let lDen : Int := Int.ofNat e.criterionLimitDen
    let tDen : Int := Int.ofNat e.criterionTolDen
    let tolScaled : Int := if e.criterionOp == .within then Int.ofNat e.criterionTolNum * lDen else 0
    let hiNum : Int := e.criterionLimitNum * tDen + tolScaled
    let hiDen : Int := lDen * tDen
    match r with
    | .runUpperBound _ _ _ _ maxVal
    | .cadUpperBound _ _ maxVal
    | .intervalUpperBound _ _ _ _ maxVal _ =>
        match e.criterionOp with
        | .lt => decide (maxVal * lDen < e.criterionLimitNum)
        | .le | .eq | .within => decide (maxVal * hiDen ≤ hiNum)
        | _ => false
    | .gciConverged _ _ _ _ _ _ maxGci _ =>
        let mg : Int := Int.ofNat maxGci
        match e.criterionOp with
        | .lt => decide (mg * lDen < e.criterionLimitNum)
        | .le => decide (mg * lDen ≤ e.criterionLimitNum)
        | _ => false
    | .artifactBound _ _ _ _ lo hi =>
        if lo > hi then false
        else match e.criterionOp with
        | .lt => decide (hi * lDen < e.criterionLimitNum)
        | .le | .eq | .within => decide (hi * hiDen ≤ hiNum)
        | _ => false
    | .runParity _ _ _ _ target absTol relTol =>
        let wNum : Int := Int.ofNat (Nat.max (absTol * 1000) (Int.natAbs target * relTol))
        let rHi : Int := target * 1000 + wNum
        match e.criterionOp with
        | .lt => decide (rHi * lDen < e.criterionLimitNum * 1000)
        | .le | .eq | .within => decide (rHi * hiDen ≤ hiNum * 1000)
        | _ => false
    | _ => false

/-- True iff a single Charter `Requirement r` mathematically implies `VcrmEntry e`. -/
def reqSemanticallyImpliesVcrm (r : Requirement) (e : VcrmEntry) : Bool :=
  if !reqCompatibleWithVcrm r e then false
  else match e.criterionOp with
  | .nonNumeric => true
  | .unsupported => false
  | .le | .lt => reqImpliesUpperForVcrm r e
  | .ge | .gt => reqImpliesLowerForVcrm r e
  | .eq | .within => reqImpliesLowerForVcrm r e && reqImpliesUpperForVcrm r e

/-- Stage 1: Frozen Charter (stored & hashed separately from evidence/extraction manifests). -/
structure Charter where
  projectName            : String
  maxVolTolMilliMm3      : Nat     -- max allowed STEP collision threshold (e.g. 1 = 0.001 mm^3)
  maxContactTolUm        : Nat     -- max allowed STEP contact graph tolerance (e.g. 200 = 0.20 mm)
  requiredModes          : List ModeSpec
  allowedDetachedParts   : List String
  allowedCollisions      : List AllowedCollision
  requirements           : List Requirement
  failedExperimentalReqs : List String := []  -- Triad 1.1 §3: any failed hardware test forces NO-GO!
  vcrmEntries            : List VcrmEntry := []  -- Triad 1.2 §1: mandatory VCRM <-> Charter coverage
  vcrmBindings           : List (String × List String) := []  -- (charterReqId, coversVcrmIds)
  deriving Repr, DecidableEq

/-- Stage 2: Raw STEP geometry evidence extracted via isolated FreeCAD/OpenCASCADE. -/
structure CadEvidence where
  cadHash                : String
  volTolMilliMm3         : Nat     -- actual vol_tol used by OCCT (must be <= Charter.maxVolTolMilliMm3)
  contactTolUm           : Nat     -- actual contact_tol used by OCCT (must be <= Charter.maxContactTolUm)
  totalSolids            : Nat
  invalidSolids          : Nat     -- includes unclosed TopoDS_Shells & mixed stray shells/faces
  booleanErrors          : Nat     -- count of OCCT boolean common() failures (must be 0!)
  reportedCollisionCount : Nat     -- raw count before serialization (must equal collisions.length!)
  collisions             : List CollisionRecord
  detachedParts          : List String
  totalVolumeMm3         : Nat
  measurements           : List MetricValue
  deriving Repr, DecidableEq

/-- Stage 3a: Raw FEM solver run extracted from a complete hashed solver bundle. -/
structure SolverRun where
  runId             : String
  mode              : String
  solver            : String
  unitSystem        : UnitSystem
  bundleSha256      : String          -- valid 64-hex SHA-256 of complete solver bundle (including *INCLUDEs)
  primaryFileSha256 : String := ""    -- valid 64-hex SHA-256 of primary raw solver file (.dat/.out)
  cadHash                  : String          -- verified STEP SHA-256 from run/mesh provenance manifest
  analysisKind             : AnalysisKind := .unknown
  hasPrestressedStaticStep : Bool := false   -- E3: true ONLY when raw deck/out proves explicit static prestress (PSTRES,ON + FSUM)
  runCompleted             : Bool
  solverErrors             : Nat
  metrics                  : List MetricValue
  intervals                : List IntervalMeasurement := []
  deriving Repr, DecidableEq

/-- E3: Metric admissibility for a concrete `SolverRun`.
    `metricAllowedForAnalysisKind` strictly enforces §2.2 (`reaction_*` requires `.static` or `.thermoMechanical`);
    a `.buckling` run may satisfy `reaction_*` ONLY when `hasPrestressedStaticStep = true` is attested from raw solver output. -/
def metricAllowedForRun (metric : String) (r : SolverRun) : Bool :=
  metricAllowedForAnalysisKind metric r.analysisKind ||
  (strStartsWith metric "reaction_" && r.analysisKind == .buckling && r.hasPrestressedStaticStep)

/-- Stage 4: Raw hashed external JSON artifact with verified CAD revision provenance. -/
structure ArtifactRecord where
  artifactId     : String
  mode           : String
  kind           : String
  artifactSha256 : String
  cadHash        : String
  metrics        : List MetricValue
  deriving Repr, DecidableEq

/-- Complete extracted evidence package (pure raw measurements + cryptographic digests). -/
structure EvidencePackage where
  cad               : CadEvidence
  runs              : List SolverRun
  gci               : List GciRawStudy
  rkdPackages       : List RkdEvidence
  artifacts         : List ArtifactRecord
  externalChecks    : List ExternalCheckRecord := []
  workingClearances : List WorkingClearanceRecord := []
  deriving Repr, DecidableEq

/-! ### Deterministic lookups & uniqueness -/

def lookupMetric (ms : List MetricValue) (k : String) : Option Int :=
  match ms.find? (fun m => m.key == k) with
  | some m => some m.value
  | none   => none

/-- Exact integer enclosure `[lo, hi]` for a metric (`lo ≤ hi`, fails closed to `none` if inverted). -/
def lookupMetricBounds (ms : List MetricValue) (k : String) : Option (Int × Int) :=
  match ms.find? (fun m => m.key == k) with
  | some m => if m.value ≤ m.hiVal then some (m.value, m.hiVal) else none
  | none   => none

/-- Triad 1.1 §1.3: Verify that a named CAD solid exists with valid volume bounds in the live STEP extraction. -/
def hasPartVolumeKey (cad : CadEvidence) (partName : String) : Bool :=
  (lookupMetricBounds cad.measurements ("part_vol_milli_mm3:" ++ partName)).isSome ||
  (lookupMetricBounds cad.measurements ("part_vol_mm3:" ++ partName)).isSome

private def fmtMetricBounds (ms : List MetricValue) (k : String) : String :=
  match lookupMetricBounds ms k with
  | none          => "none"
  | some (lo, hi) => if lo == hi then s!"some {lo}" else s!"some [{lo}, {hi}]"

def lookupInterval (ims : List IntervalMeasurement) (k : String) : Option IntervalMeasurement :=
  ims.find? (fun m => m.metric == k)

def lookupRun (runs : List SolverRun) (id : String) : Option SolverRun :=
  runs.find? (fun r => r.runId == id)

def lookupGci (studies : List GciRawStudy) (id : String) : Option GciRawStudy :=
  studies.find? (fun g => g.studyId == id)

def lookupRkd (pkgs : List RkdEvidence) (id : String) : Option RkdEvidence :=
  pkgs.find? (fun r => r.packageId == id)

def lookupArtifact (arts : List ArtifactRecord) (id : String) : Option ArtifactRecord :=
  arts.find? (fun a => a.artifactId == id)

def lookupExternalCheck (checks : List ExternalCheckRecord) (id : String) : Option ExternalCheckRecord :=
  checks.find? (fun c => c.checkId == id)

def lookupWorkingClearance (wcs : List WorkingClearanceRecord) (id : String) : Option WorkingClearanceRecord :=
  wcs.find? (fun w => w.clearanceId == id)

/-! ### Integrity predicates -/

def CollisionAuthorized (allowed : List AllowedCollision) (col : CollisionRecord) : Prop :=
  ∃ a ∈ allowed,
    ((a.partA = col.partA ∧ a.partB = col.partB) ∨ (a.partA = col.partB ∧ a.partB = col.partA)) ∧
    col.volumeMilliMm3 ≤ a.maxVolumeMilliMm3

instance (allowed : List AllowedCollision) (col : CollisionRecord) :
    Decidable (CollisionAuthorized allowed col) := by
  unfold CollisionAuthorized; infer_instance

def CadIntegrity (c : Charter) (cad : CadEvidence) : Prop :=
  isValidSha256Hex cad.cadHash = true ∧
  cad.volTolMilliMm3 ≤ c.maxVolTolMilliMm3 ∧
  cad.contactTolUm ≤ c.maxContactTolUm ∧
  cad.totalSolids > 0 ∧
  cad.invalidSolids = 0 ∧
  cad.booleanErrors = 0 ∧
  cad.collisions.length = cad.reportedCollisionCount ∧
  (∀ col ∈ cad.collisions, CollisionAuthorized c.allowedCollisions col) ∧
  (∀ name ∈ cad.detachedParts, name ∈ c.allowedDetachedParts) ∧
  allDistinctList (cad.measurements.map (·.key))

instance (c : Charter) (cad : CadEvidence) : Decidable (CadIntegrity c cad) := by
  unfold CadIntegrity; infer_instance

def RunIntegrity (cadHash : String) (r : SolverRun) : Prop :=
  r.cadHash = cadHash ∧
  isValidSha256Hex r.bundleSha256 = true ∧
  (r.primaryFileSha256 = "" ∨ isValidSha256Hex r.primaryFileSha256 = true) ∧
  r.runCompleted = true ∧
  r.solverErrors = 0 ∧
  allDistinctList (r.metrics.map (·.key)) ∧
  allDistinctList (r.intervals.map (·.metric)) ∧
  (∀ im ∈ r.intervals, im.isValid)

instance (h : String) (r : SolverRun) : Decidable (RunIntegrity h r) := by
  unfold RunIntegrity; infer_instance

def GciIntegrity (cadHash : String) (g : GciRawStudy) : Prop :=
  g.cadHash = cadHash ∧
  g.medCadHash = cadHash ∧
  g.coarseCadHash = cadHash ∧
  g.medCompleted = true ∧
  g.medErrors = 0 ∧
  g.coarseCompleted = true ∧
  g.coarseErrors = 0 ∧
  isValidSha256Hex g.fineBundleSha256 = true ∧
  isValidSha256Hex g.medBundleSha256 = true ∧
  isValidSha256Hex g.coarseBundleSha256 = true ∧
  g.fineBundleSha256 ≠ g.medBundleSha256 ∧
  g.medBundleSha256 ≠ g.coarseBundleSha256 ∧
  g.fineBundleSha256 ≠ g.coarseBundleSha256

instance (h : String) (g : GciRawStudy) : Decidable (GciIntegrity h g) := by
  unfold GciIntegrity; infer_instance

def ArtifactIntegrity (cadHash : String) (a : ArtifactRecord) : Prop :=
  a.cadHash = cadHash ∧
  isValidSha256Hex a.artifactSha256 = true ∧
  allDistinctList (a.metrics.map (·.key))

instance (h : String) (a : ArtifactRecord) : Decidable (ArtifactIntegrity h a) := by
  unfold ArtifactIntegrity; infer_instance

def ExternalCheckIntegrity (cadHash : String) (ec : ExternalCheckRecord) : Prop :=
  ec.cadHash = cadHash ∧
  ec.ownerTool ≠ "" ∧
  ec.toolVersion ≠ "" ∧
  ec.scope ≠ "" ∧
  ec.envelopeStatusOk = true ∧
  ec.hasAgentAssumption = false ∧
  ec.status ≠ .diagnostic ∧
  isValidSha256Hex ec.inputSha256 = true ∧
  isValidSha256Hex ec.reportSha256 = true

instance (h : String) (ec : ExternalCheckRecord) : Decidable (ExternalCheckIntegrity h ec) := by
  unfold ExternalCheckIntegrity; infer_instance

/-- Check whether an external report status is acceptable for qualification.
    CRITICAL (Triad 1.0 §1 / §3.2): `diagnostic`, `fail`, `inconclusive`, and `usageError`
    can NEVER pass! `pass` and `qualified` pass; `warn` passes ONLY if `allowWarn = true`. -/
def CheckStatusAllowed (allowWarn : Bool) (st : CheckStatus) : Prop :=
  match st with
  | .pass      => True
  | .qualified => True
  | .warn      => allowWarn = true
  | _          => False

instance (aw : Bool) (st : CheckStatus) : Decidable (CheckStatusAllowed aw st) := by
  cases st <;> (unfold CheckStatusAllowed; infer_instance)

private def hasMetricKey (ms : List MetricValue) (k : String) : Bool :=
  (ms.find? (fun m => m.key == k)).isSome

/-- W2: Resolve exact conservative `[lo, hi]` volume bounds in milli-mm^3 for a named part or `"*"`.
    Fails closed (`none`) if any present volume measurement has inverted bounds (`lo > hi`) or
    if `milli_mm3` and `mm3` bounds disagree! -/
private def resolveSingleVolMilli (cad : CadEvidence) (partName : String) : Option (Nat × Nat) :=
  let milliKey := if partName == "*" then "total_volume_milli_mm3" else "part_vol_milli_mm3:" ++ partName
  let mm3Key   := if partName == "*" then "total_volume_mm3"       else "part_vol_mm3:" ++ partName
  let hasMilli := hasMetricKey cad.measurements milliKey
  let hasMm3   := hasMetricKey cad.measurements mm3Key
  let milliOpt := lookupMetricBounds cad.measurements milliKey
  let mm3Opt   := lookupMetricBounds cad.measurements mm3Key
  if (hasMilli && milliOpt.isNone) || (hasMm3 && mm3Opt.isNone) then none
  else
    match milliOpt, mm3Opt with
    | some (mLo, mHi), some (vLo, vHi) =>
        if mLo ≥ 0 && vLo ≥ 0 && vLo * 1000 ≤ mLo && mHi ≤ vHi * 1000 then
          some (mLo.toNat, mHi.toNat)
        else none
    | some (mLo, mHi), none =>
        if mLo ≥ 0 then some (mLo.toNat, mHi.toNat) else none
    | none, some (vLo, vHi) =>
        if vLo ≥ 0 then some ((vLo * 1000).toNat, (vHi * 1000).toNat) else none
    | none, none =>
        if partName == "*" then some (cad.totalVolumeMm3 * 1000, cad.totalVolumeMm3 * 1000)
        else none

def resolvePartVolumes (cad : CadEvidence) : List PartMaterial → Option (List MaterialVolume)
  | [] => some []
  | pm :: rest =>
      match resolvePartVolumes cad rest with
      | none => none
      | some tail =>
          match resolveSingleVolMilli cad pm.partName with
          | some (vLo, vHi) =>
              some ({ partName := pm.partName, volumeMilliMm3Lo := vLo, volumeMilliMm3Hi := vHi, densityKgM3 := pm.densityKgM3 } :: tail)
          | none => none

/-- Non-overlapping part-material domain invariant (no duplicate parts, positive densities, no `*` + named mix). -/
def SubmodelDomainValid (parts : List PartMaterial) : Prop :=
  parts ≠ [] ∧
  allDistinctList (parts.map (·.partName)) ∧
  (∀ pm ∈ parts, pm.densityKgM3 > 0) ∧
  ("*" ∈ parts.map (·.partName) → parts.length = 1)

instance (parts : List PartMaterial) : Decidable (SubmodelDomainValid parts) := by
  unfold SubmodelDomainValid; infer_instance

/-- Static/RKD/DFM/tolerance scopes in `TRIAD_1_0_CONTRACT.md` that have no operating mode
    (e.g. `MechDfX` `ssot_bom_check.py`, `dfm_inspection_check.py`, `tolerance_bearing_check.py`
    emit `modes_checked: []`). Mode-dependent scopes (`cots_envelope`, `gci_convergence`,
    `solver_evidence`, `cad_dfa`, `ergonomics`, etc.) MUST explicitly list `mode ∈ modesChecked`. -/
def isModeAgnosticScope (scope : String) : Bool :=
  scope == "ssot_bom" || scope == "dfm_inspection" || scope == "tolerance_bearing"

/-- E1 + R1: Bind every `ssot_bom` external check's `inputSha256` (and declared technical `revision`)
    to the exact `RkdEvidence.packageSha256` being qualified. Fails closed on ambiguity (>1 RKD packages
    without explicit frozen Charter `boundRkdPackageId`), stale SSOT reports, or revision conflict! -/
def SsotInputBoundToRkd (rkds : List RkdEvidence) (boundPkgId : String) (ec : ExternalCheckRecord) : Prop :=
  if ec.scope ≠ "ssot_bom" then True
  else if boundPkgId ≠ "" then
    match lookupRkd rkds boundPkgId with
    | none     => False
    | some rkd =>
        ec.inputSha256 = rkd.packageSha256 ∧
        (ec.revision ≠ "" → rkd.revision ≠ "" → ec.revision = rkd.revision)
  else
    match rkds with
    | [rkd] =>
        ec.inputSha256 = rkd.packageSha256 ∧
        (ec.revision ≠ "" → rkd.revision ≠ "" → ec.revision = rkd.revision)
    | []    => True
    | _     => False

instance (rkds : List RkdEvidence) (bid : String) (ec : ExternalCheckRecord) :
    Decidable (SsotInputBoundToRkd rkds bid ec) := by
  unfold SsotInputBoundToRkd
  split
  · infer_instance
  · split
    · cases lookupRkd rkds bid <;> (dsimp only; infer_instance)
    · cases rkds with
      | nil => dsimp only; infer_instance
      | cons a rest =>
        cases rest <;> (dsimp only; infer_instance)

/-- Q1 + R3-06 + R3-12 + R3-13: Orientation binding for `workingClearance`:
    Charter MUST unconditionally pin valid `(expectedNsetA, expectedNsetB, expectedClosureMode, expectedDirection)`
    and FEM `source_nsets` MUST strictly match (or simultaneously swap NSETs with inverted axis/unit-normal).
    Changing FEM JSON provenance labels NEVER bypasses orientation or live solver closure checks! -/
def WorkingClearanceOrientationBound (wc : WorkingClearanceRecord)
    (expNsetA expNsetB expMethod expDir : String) (expDirVec : RatVec3) : Prop :=
  clearanceOrientationMatches
    wc.fem.sourceNsetA wc.fem.sourceNsetB wc.fem.sourceMethod wc.fem.sourceDirection wc.fem.sourceDirVec
    expNsetA expNsetB expMethod expDir expDirVec = true

instance (wc : WorkingClearanceRecord) (ea eb em ed : String) (ev : RatVec3) :
    Decidable (WorkingClearanceOrientationBound wc ea eb em ed ev) := by
  unfold WorkingClearanceOrientationBound; infer_instance

/-- Q2 + R3-08 + R3-09 + R4-08 + R5-05..07 + Triad 1.2 §7.2: Live 3-grid GCI binding for `workingClearance`. -/
def WorkingClearanceGciBound (p : EvidencePackage) (mode : String) (run : SolverRun)
    (wc : WorkingClearanceRecord) (gciStudyId expNsetA expNsetB expMethod expDir : String)
    (expDirVec : RatVec3) : Prop :=
  if wc.fem.uncertaintyKind ≠ .gciBound then True
  else
    gciStudyId ≠ "" ∧
    match lookupGci p.gci gciStudyId with
    | none   => False
    | some g =>
        let e21Abs : Nat := Int.natAbs (g.f2Scaled - g.f1Scaled)
        let e32Abs : Nat := Int.natAbs (g.f3Scaled - g.f2Scaled)
        g.mode = mode ∧
        g.unitSystem = run.unitSystem ∧
        g.fineBundleSha256 = run.bundleSha256 ∧
        gciQoiMatchesClearance g.qoiMethod g.qoiNsetA g.qoiNsetB g.qoiDirVec expNsetA expNsetB expMethod expDir expDirVec = true ∧
        g.h1Um > 0 ∧
        g.h2Um * 1000 ≥ 1300 * g.h1Um ∧
        g.h3Um * 1000 ≥ 1300 * g.h2Um ∧
        g.f1Scaled > 0 ∧
        g.f2Scaled ≥ 0 ∧
        g.f3Scaled ≥ 0 ∧
        g.f1Pm > 0 ∧
        g.f2Pm ≥ 0 ∧
        g.f3Pm ≥ 0 ∧
        (g.f2Scaled - g.f1Scaled) * (g.f3Scaled - g.f2Scaled) > 0 ∧
        (g.h2Um * g.h2Um ≤ g.h1Um * g.h3Um → e21Abs < e32Abs) ∧
        g.status = .pass ∧
        GciPrimaryCertSound g true g.gciFinePermille ∧
        g.f1Pm ≤ wc.fem.liveDgUm * 1000000 + 1 ∧
        wc.fem.liveDgUm * 1000000 < g.f1Pm + 1000001 ∧
        wc.fem.uNumUm ≥ Int.ofNat g.gciFineAbsUmCeil

instance (p : EvidencePackage) (mode : String) (run : SolverRun) (wc : WorkingClearanceRecord)
    (gid ea eb em ed : String) (ev : RatVec3) :
    Decidable (WorkingClearanceGciBound p mode run wc gid ea eb em ed ev) := by
  unfold WorkingClearanceGciBound
  split
  · infer_instance
  · cases lookupGci p.gci gid <;> (dsimp only; infer_instance)

/-- Evaluate one frozen Charter requirement against raw EvidencePackage (`PROVED` check). -/
def RequirementSatisfied (p : EvidencePackage) : Requirement → Prop
  | .runParity _ mode runId metric target absTol relTol =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          match lookupMetricBounds r.metrics metric with
          | none          => False
          | some (lo, hi) =>
              absOrRelWithin lo target absTol relTol ∧
              absOrRelWithin hi target absTol relTol
  | .runLowerBound _ mode runId metric minVal =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          match lookupMetricBounds r.metrics metric with
          | none         => False
          | some (lo, _) => lo ≥ minVal
  | .runUpperBound _ mode runId metric maxVal =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          match lookupMetricBounds r.metrics metric with
          | none         => False
          | some (_, hi) => hi ≤ maxVal
  | .runUnitSystem _ mode runId expectedUnits =>
      match lookupRun p.runs runId with
      | none   => False
      | some r => r.mode = mode ∧ r.unitSystem = expectedUnits
  | .submodelMassParity _ mode runId parts tol =>
      SubmodelDomainValid parts ∧
      match lookupRun p.runs runId, resolvePartVolumes p.cad parts with
      | some r, some resolved =>
          r.mode = mode ∧
          metricAllowedForRun "mesh_mass_g" r = true ∧
          match lookupMetricBounds r.metrics "mesh_mass_g" with
          | none          => False
          | some (lo, hi) => multiMaterialMassParityBounds lo hi resolved tol
      | _, _ => False
  | .crossSolver _ mode runA runB metric absTol relTol =>
      runA ≠ runB ∧
      match lookupRun p.runs runA, lookupRun p.runs runB with
      | some rA, some rB =>
          rA.mode = mode ∧
          rB.mode = mode ∧
          rA.solver ≠ rB.solver ∧
          rA.bundleSha256 ≠ rB.bundleSha256 ∧
          metricAllowedForRun metric rA = true ∧
          metricAllowedForRun metric rB = true ∧
          match lookupMetricBounds rA.metrics metric, lookupMetricBounds rB.metrics metric with
          | some (loA, hiA), some (loB, hiB) =>
              absOrRelWithin loA loB absTol relTol ∧ absOrRelWithin loB loA absTol relTol ∧
              absOrRelWithin loA hiB absTol relTol ∧ absOrRelWithin hiB loA absTol relTol ∧
              absOrRelWithin hiA loB absTol relTol ∧ absOrRelWithin loB hiA absTol relTol ∧
              absOrRelWithin hiA hiB absTol relTol ∧ absOrRelWithin hiB hiA absTol relTol
          | _, _ => False
      | _, _ => False
  | .gciConverged _ mode studyId targetRunId qoiKey formalOrderMilli maxGci allowMarginal =>
      match lookupGci p.gci studyId, lookupRun p.runs targetRunId with
      | some g, some tr =>
          g.mode = mode ∧
          tr.mode = mode ∧
          g.unitSystem = tr.unitSystem ∧
          g.fineBundleSha256 = tr.bundleSha256 ∧
          GciMathSound g qoiKey formalOrderMilli maxGci allowMarginal
      | _, _ => False
  | .intervalUpperBound _ mode runId metric limit allowedKinds =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          allowedKinds ≠ [] ∧
          match lookupInterval r.intervals metric with
          | none    => False
          | some im =>
              im.isValid ∧
              im.uncertaintyKind ∈ allowedKinds ∧
              evalUpperBound im.toInterval limit = .proved
  | .intervalLowerBound _ mode runId metric limit allowedKinds =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          allowedKinds ≠ [] ∧
          match lookupInterval r.intervals metric with
          | none    => False
          | some im =>
              im.isValid ∧
              im.uncertaintyKind ∈ allowedKinds ∧
              evalLowerBound im.toInterval limit = .proved
  | .workingClearance _ mode clearanceId solverRunId expA expB gReqUm allowedKinds
      gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec =>
      match lookupWorkingClearance p.workingClearances clearanceId, lookupRun p.runs solverRunId with
      | some wc, some run =>
          WorkingClearanceSound p.cad.cadHash wc mode expA expB gReqUm allowedKinds ∧
          run.mode = mode ∧
          (wc.fem.solverSha256 = run.primaryFileSha256 ∨ wc.fem.solverSha256 = run.bundleSha256) ∧
          run.analysisKind = wc.fem.analysisKind ∧
          (∀ part ∈ expA ++ expB, hasPartVolumeKey p.cad part = true) ∧
          WorkingClearanceOrientationBound wc expNsetA expNsetB expClosureMode expDir expDirVec ∧
          WorkingClearanceGciBound p mode run wc gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec
      | _, _ => False
  | .cadLowerBound _ metric minVal =>
      match lookupMetricBounds p.cad.measurements metric with
      | none         => False
      | some (lo, _) => lo ≥ minVal
  | .cadUpperBound _ metric maxVal =>
      match lookupMetricBounds p.cad.measurements metric with
      | none         => False
      | some (_, hi) => hi ≤ maxVal
  | .rkdPackage _ _ pkgId rc =>
      match lookupRkd p.rkdPackages pkgId with
      | none     => False
      | some pkg => RkdPackageSound rc p.cad.cadHash pkg
  | .artifactBound _ mode artId metric minVal maxVal =>
      match lookupArtifact p.artifacts artId with
      | none   => False
      | some a =>
          a.mode = mode ∧
          match lookupMetricBounds a.metrics metric with
          | none          => False
          | some (lo, hi) => minVal ≤ lo ∧ hi ≤ maxVal
  | .externalCheckPassed _ mode checkId expectedOwner expectedScope allowWarn reqItems allowedSkipped boundRkdId =>
      match lookupExternalCheck p.externalChecks checkId with
      | none    => False
      | some ec =>
          ec.ownerTool = expectedOwner ∧
          ec.scope = expectedScope ∧
          (mode ∈ ec.modesChecked ∨ (isModeAgnosticScope expectedScope = true ∧ ec.modesChecked = [])) ∧
          ec.hasAgentAssumption = false ∧
          (∀ s ∈ ec.skippedChecks, s ∈ allowedSkipped) ∧
          (∀ item ∈ reqItems, item ∈ ec.checkedItems ∧ item ∉ ec.skippedChecks) ∧
          CheckStatusAllowed allowWarn ec.status ∧
          SsotInputBoundToRkd p.rkdPackages boundRkdId ec

instance (p : EvidencePackage) (req : Requirement) : Decidable (RequirementSatisfied p req) := by
  cases req with
  | runParity _ _ runId metric _ _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetricBounds r.metrics metric <;> (dsimp only; infer_instance)
  | runLowerBound _ _ runId metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetricBounds r.metrics metric <;> (dsimp only; infer_instance)
  | runUpperBound _ _ runId metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetricBounds r.metrics metric <;> (dsimp only; infer_instance)
  | runUnitSystem _ _ runId _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId <;> (dsimp only; infer_instance)
  | submodelMassParity _ _ runId parts _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r =>
          cases resolvePartVolumes p.cad parts with
          | none => dsimp only; infer_instance
          | some _ => dsimp only; cases lookupMetricBounds r.metrics "mesh_mass_g" <;> (dsimp only; infer_instance)
  | crossSolver _ _ runA runB metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runA with
      | none => dsimp only; infer_instance
      | some rA =>
          cases lookupRun p.runs runB with
          | none => dsimp only; infer_instance
          | some rB =>
              dsimp only
              cases lookupMetricBounds rA.metrics metric with
              | none => dsimp only; infer_instance
              | some _ => cases lookupMetricBounds rB.metrics metric <;> (dsimp only; infer_instance)
  | gciConverged _ _ studyId targetRunId _ _ _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupGci p.gci studyId with
      | none => dsimp only; infer_instance
      | some _ => cases lookupRun p.runs targetRunId <;> (dsimp only; infer_instance)
  | intervalUpperBound _ _ runId metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupInterval r.intervals metric <;> (dsimp only; infer_instance)
  | intervalLowerBound _ _ runId metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupInterval r.intervals metric <;> (dsimp only; infer_instance)
  | workingClearance _ _ cid solverRunId _ _ _ _ _ _ _ _ _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupWorkingClearance p.workingClearances cid with
      | none => dsimp only; infer_instance
      | some _ => cases lookupRun p.runs solverRunId <;> (dsimp only; infer_instance)
  | cadLowerBound _ metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupMetricBounds p.cad.measurements metric <;> (dsimp only; infer_instance)
  | cadUpperBound _ metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupMetricBounds p.cad.measurements metric <;> (dsimp only; infer_instance)
  | rkdPackage _ _ pkgId _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRkd p.rkdPackages pkgId <;> (dsimp only; infer_instance)
  | artifactBound _ _ artId metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupArtifact p.artifacts artId with
      | none => dsimp only; infer_instance
      | some a => dsimp only; cases lookupMetricBounds a.metrics metric <;> (dsimp only; infer_instance)
  | externalCheckPassed _ _ checkId _ _ _ _ _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupExternalCheck p.externalChecks checkId <;> (dsimp only; infer_instance)

/-- Check whether an interval / working-clearance requirement is cleanly `INDETERMINATE`
    (all integrity, provenance, hash, mode, and `UncertaintyKind` checks hold, but the
    uncertainty interval straddles the requirement bound). -/
def RequirementIndeterminate (p : EvidencePackage) : Requirement → Prop
  | .intervalUpperBound _ mode runId metric limit allowedKinds =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          allowedKinds ≠ [] ∧
          match lookupInterval r.intervals metric with
          | none    => False
          | some im =>
              im.isValid ∧
              im.uncertaintyKind ∈ allowedKinds ∧
              evalUpperBound im.toInterval limit = .indeterminate
  | .intervalLowerBound _ mode runId metric limit allowedKinds =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          metricAllowedForRun metric r = true ∧
          allowedKinds ≠ [] ∧
          match lookupInterval r.intervals metric with
          | none    => False
          | some im =>
              im.isValid ∧
              im.uncertaintyKind ∈ allowedKinds ∧
              evalLowerBound im.toInterval limit = .indeterminate
  | .workingClearance _ mode clearanceId solverRunId expA expB gReqUm allowedKinds
      gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec =>
      match lookupWorkingClearance p.workingClearances clearanceId, lookupRun p.runs solverRunId with
      | some wc, some run =>
          WorkingClearanceIndeterminate p.cad.cadHash wc mode expA expB gReqUm allowedKinds ∧
          run.mode = mode ∧
          (wc.fem.solverSha256 = run.primaryFileSha256 ∨ wc.fem.solverSha256 = run.bundleSha256) ∧
          run.analysisKind = wc.fem.analysisKind ∧
          (∀ part ∈ expA ++ expB, hasPartVolumeKey p.cad part = true) ∧
          WorkingClearanceOrientationBound wc expNsetA expNsetB expClosureMode expDir expDirVec ∧
          WorkingClearanceGciBound p mode run wc gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec
      | _, _ => False
  | _ => False

instance (p : EvidencePackage) (req : Requirement) : Decidable (RequirementIndeterminate p req) := by
  cases req with
  | intervalUpperBound _ _ runId metric _ _ =>
      dsimp only [RequirementIndeterminate]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupInterval r.intervals metric <;> (dsimp only; infer_instance)
  | intervalLowerBound _ _ runId metric _ _ =>
      dsimp only [RequirementIndeterminate]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupInterval r.intervals metric <;> (dsimp only; infer_instance)
  | workingClearance _ _ cid solverRunId _ _ _ _ _ _ _ _ _ _ =>
      dsimp only [RequirementIndeterminate]
      cases lookupWorkingClearance p.workingClearances cid with
      | none => dsimp only; infer_instance
      | some _ => cases lookupRun p.runs solverRunId <;> (dsimp only; infer_instance)
  | _ => dsimp only [RequirementIndeterminate]; infer_instance

/-- Every required mode must be covered by a requirement matching its `ModeKind`. -/
def ModeHasRequirement (reqs : List Requirement) (ms : ModeSpec) : Prop :=
  ∃ r ∈ reqs, r.coversMode ms

instance (reqs : List Requirement) (ms : ModeSpec) : Decidable (ModeHasRequirement reqs ms) := by
  unfold ModeHasRequirement; infer_instance

/-- Addendum 1.2.1 §A4 (Round 2 E1): Verify target-object identity between a VCRM row and a covering
    Charter `Requirement` across both `reqs` and `p` (`EvidencePackage`):
    - If `e.targetObject` matches any known ID in that entity family -> require exact ID match (`objId == e.targetObject`).
    - If `e.targetObject` is a free-text label AND `>1` distinct IDs exist in `e.mode` -> fail closed (ambiguous target!). -/
def reqTargetMatchesVcrm (p : EvidencePackage) (reqs : List Requirement) (r : Requirement) (e : VcrmEntry) : Bool :=
  let tgt := e.targetObject
  if tgt == "" then false
  else
    let allRuns : List String := (p.runs.map (·.runId)) ++ (reqs.filterMap (fun q => (reqModeRunOpt q).map Prod.snd))
    let modeRuns : List String :=
      ((p.runs.filter (fun rn => rn.mode == e.mode)).map (·.runId)) ++
      (reqs.filterMap (fun q => match reqModeRunOpt q with | some (m, rid) => if m == e.mode then some rid else none | none => none))
    let allWcs : List String := (p.workingClearances.map (·.clearanceId)) ++ (reqs.filterMap (fun q => (reqModeWcOpt q).map Prod.snd))
    let modeWcs : List String :=
      ((p.workingClearances.filter (fun w => w.fem.mode == e.mode)).map (·.clearanceId)) ++
      (reqs.filterMap (fun q => match reqModeWcOpt q with | some (m, cid) => if m == e.mode then some cid else none | none => none))
    let allRkds : List String := (p.rkdPackages.map (·.packageId)) ++ (reqs.filterMap (fun q => (reqModeRkdOpt q).map Prod.snd))
    let modeRkds : List String :=
      (reqs.filterMap (fun q => match reqModeRkdOpt q with | some (m, pid) => if m == e.mode then some pid else none | none => none)) ++
      (p.rkdPackages.map (·.packageId))
    let allArts : List String := (p.artifacts.map (·.artifactId)) ++ (reqs.filterMap (fun q => (reqModeArtOpt q).map Prod.snd))
    let modeArts : List String :=
      ((p.artifacts.filter (fun a => a.mode == e.mode)).map (·.artifactId)) ++
      (reqs.filterMap (fun q => match reqModeArtOpt q with | some (m, aid) => if m == e.mode then some aid else none | none => none))
    let allExts : List String := (p.externalChecks.map (·.checkId)) ++ (reqs.filterMap (fun q => (reqModeExtOpt q).map Prod.snd))
    let modeExts : List String :=
      (reqs.filterMap (fun q => match reqModeExtOpt q with | some (m, cid) => if m == e.mode then some cid else none | none => none))
    match r with
    | .runUpperBound _ _ rid _ _
    | .runLowerBound _ _ rid _ _
    | .runParity _ _ rid _ _ _ _
    | .intervalUpperBound _ _ rid _ _ _
    | .intervalLowerBound _ _ rid _ _ _
    | .gciConverged _ _ _ rid _ _ _ _ =>
        if rid == tgt then true
        else if allRuns.contains tgt then false
        else !(modeRuns.any (fun other => other != rid))
    | .workingClearance _ _ cid srid _ _ _ _ _ _ _ _ _ _ =>
        if cid == tgt || (srid != "" && srid == tgt) then true
        else if allWcs.contains tgt || allRuns.contains tgt then false
        else !(modeWcs.any (fun other => other != cid))
    | .rkdPackage _ _ pid _ =>
        if pid == tgt then true
        else if allRkds.contains tgt then false
        else !(modeRkds.any (fun other => other != pid))
    | .artifactBound _ _ aid _ _ _ =>
        if aid == tgt then true
        else if allArts.contains tgt then false
        else !(modeArts.any (fun other => other != aid))
    | .externalCheckPassed _ _ cid _ _ _ _ _ _ =>
        if cid == tgt then true
        else if allExts.contains tgt then false
        else !(modeExts.any (fun other => other != cid))
    | .cadUpperBound _ _ _
    | .cadLowerBound _ _ _ => true
    | _ => false

/-- Addendum 1.2.1 §A4 (Round 2 E1): True iff `reqs` bound to `e.reqId` are non-empty, ALL match mode,
    target object, and metric, and their conjunction mathematically implies `e`'s criterion. -/
def vcrmCoveredSemantically (p : EvidencePackage) (reqs : List Requirement) (bindings : List (String × List String)) (e : VcrmEntry) : Bool :=
  let bound := reqs.filter (fun r => reqCoversVcrmId bindings r e.reqId)
  (!bound.isEmpty) &&
  bound.all (fun r => reqCompatibleWithVcrm r e && reqTargetMatchesVcrm p reqs r e) &&
  (bound.any (fun r => reqSemanticallyImpliesVcrm r e) ||
   ((e.criterionOp == .eq || e.criterionOp == .within) &&
    bound.any (fun r => reqImpliesLowerForVcrm r e) &&
    bound.any (fun r => reqImpliesUpperForVcrm r e)))

/-- Triad 1.2 §1 + Addendum 1.2.1 §A4 mandatory semantic VCRM coverage predicate
    (closes unbound VCRM, wrong-mode/weakened-limit, AND wrong-target-object loopholes!). -/
def VcrmEntryValid (p : EvidencePackage) (reqs : List Requirement) (bindings : List (String × List String)) (e : VcrmEntry) : Prop :=
  e.reqId ≠ "" ∧
  e.experimentalFailed = false ∧
  if e.excluded = true then
    hasNonBlankChar e.exclusionReason = true
  else
    e.importedAnalysisFailed = false ∧
    vcrmCoveredSemantically p reqs bindings e = true ∧
    (∃ r ∈ reqs, reqCoversVcrmId bindings r e.reqId = true)

instance (p : EvidencePackage) (reqs : List Requirement) (bindings : List (String × List String)) (e : VcrmEntry) :
    Decidable (VcrmEntryValid p reqs bindings e) := by
  unfold VcrmEntryValid; infer_instance

/-- MASTER QUALIFICATION PROPOSITION (v4.5 / Triad 1.2). -/
def QualifiedPackage (c : Charter) (p : EvidencePackage) : Prop :=
  c.requirements ≠ [] ∧
  allDistinctList (c.requirements.map Requirement.id) ∧
  c.failedExperimentalReqs = [] ∧
  allDistinctList (c.vcrmEntries.map (·.reqId)) ∧
  (∀ e ∈ c.vcrmEntries, VcrmEntryValid p c.requirements c.vcrmBindings e) ∧
  (∀ ms ∈ c.requiredModes, ModeHasRequirement c.requirements ms) ∧
  CadIntegrity c p.cad ∧
  allDistinctList (p.runs.map (·.runId)) ∧
  (∀ r ∈ p.runs, RunIntegrity p.cad.cadHash r) ∧
  allDistinctList (p.gci.map (·.studyId)) ∧
  (∀ g ∈ p.gci, GciIntegrity p.cad.cadHash g) ∧
  allDistinctList (p.rkdPackages.map (·.packageId)) ∧
  allDistinctList (p.artifacts.map (·.artifactId)) ∧
  (∀ a ∈ p.artifacts, ArtifactIntegrity p.cad.cadHash a) ∧
  allDistinctList (p.externalChecks.map (·.checkId)) ∧
  (∀ ec ∈ p.externalChecks, ExternalCheckIntegrity p.cad.cadHash ec) ∧
  allDistinctList (p.workingClearances.map (·.clearanceId)) ∧
  (∀ wc ∈ p.workingClearances, WorkingClearanceIntegrity p.cad.cadHash wc) ∧
  (∀ req ∈ c.requirements, RequirementSatisfied p req)

instance (c : Charter) (p : EvidencePackage) : Decidable (QualifiedPackage c p) := by
  unfold QualifiedPackage; infer_instance

/-- Kernel-decidable 3-valued `INDETERMINATE` package state:
    every integrity invariant holds (including mandatory VCRM coverage & zero failed hardware tests),
    zero requirements are strictly refuted, and at least one interval / working-clearance
    requirement straddles its bound (`IntervalVerdict.indeterminate`). -/
def PackageIndeterminate (c : Charter) (p : EvidencePackage) : Prop :=
  c.requirements ≠ [] ∧
  allDistinctList (c.requirements.map Requirement.id) ∧
  c.failedExperimentalReqs = [] ∧
  allDistinctList (c.vcrmEntries.map (·.reqId)) ∧
  (∀ e ∈ c.vcrmEntries, VcrmEntryValid p c.requirements c.vcrmBindings e) ∧
  (∀ ms ∈ c.requiredModes, ModeHasRequirement c.requirements ms) ∧
  CadIntegrity c p.cad ∧
  allDistinctList (p.runs.map (·.runId)) ∧
  (∀ r ∈ p.runs, RunIntegrity p.cad.cadHash r) ∧
  allDistinctList (p.gci.map (·.studyId)) ∧
  (∀ g ∈ p.gci, GciIntegrity p.cad.cadHash g) ∧
  allDistinctList (p.rkdPackages.map (·.packageId)) ∧
  allDistinctList (p.artifacts.map (·.artifactId)) ∧
  (∀ a ∈ p.artifacts, ArtifactIntegrity p.cad.cadHash a) ∧
  allDistinctList (p.externalChecks.map (·.checkId)) ∧
  (∀ ec ∈ p.externalChecks, ExternalCheckIntegrity p.cad.cadHash ec) ∧
  allDistinctList (p.workingClearances.map (·.clearanceId)) ∧
  (∀ wc ∈ p.workingClearances, WorkingClearanceIntegrity p.cad.cadHash wc) ∧
  (∀ req ∈ c.requirements, RequirementSatisfied p req ∨ RequirementIndeterminate p req) ∧
  (∃ req ∈ c.requirements, RequirementIndeterminate p req)

instance (c : Charter) (p : EvidencePackage) : Decidable (PackageIndeterminate c p) := by
  unfold PackageIndeterminate; infer_instance

/-! ### Human-readable diagnostic report -/

private def checkObligation (P : Prop) [Decidable P] (msg : String) : List String :=
  if decide P then [] else [msg]

private def checkAll {α : Type} (xs : List α) (P : α → Prop) [∀ x, Decidable (P x)]
    (msg : α → String) : List String :=
  match xs with
  | []      => []
  | a :: as => if decide (P a) then checkAll as P msg else msg a :: checkAll as P msg

private def describeReqFailure (p : EvidencePackage) (req : Requirement) : String :=
  match req with
  | .runParity id mode runId metric target absTol relTol =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={fmtMetricBounds r.metrics metric}"
      s!"[REQ/{id}] runParity({runId}.{metric} vs {target} ±{absTol}/{relTol}‰, mode={mode}): {found}"
  | .runLowerBound id mode runId metric minVal =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={fmtMetricBounds r.metrics metric}"
      s!"[REQ/{id}] runLowerBound({runId}.{metric} >= {minVal}, mode={mode}): {found}"
  | .runUpperBound id mode runId metric maxVal =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={fmtMetricBounds r.metrics metric}"
      s!"[REQ/{id}] runUpperBound({runId}.{metric} <= {maxVal}, mode={mode}): {found}"
  | .runUnitSystem id mode runId expectedUnits =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, units={r.unitSystem.label}"
      s!"[REQ/{id}] runUnitSystem({runId} == {expectedUnits.label}, mode={mode}): {found}"
  | .submodelMassParity id mode runId parts tol =>
      let expStr := match resolvePartVolumes p.cad parts with
        | none => "missing_or_invalid_step_part_volume"
        | some res => s!"expected_ng=[{totalMassNanoGLo res},{totalMassNanoGHi res}]"
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, mesh_mass_g={fmtMetricBounds r.metrics "mesh_mass_g"}, {expStr}"
      s!"[REQ/{id}] submodelMassParity({runId} ±{tol}‰, mode={mode}): {found}"
  | .crossSolver id mode runA runB metric absTol relTol =>
      let sA := match lookupRun p.runs runA with
        | none => "missing"
        | some r => s!"{r.solver}:{lookupMetric r.metrics metric}"
      let sB := match lookupRun p.runs runB with
        | none => "missing"
        | some r => s!"{r.solver}:{lookupMetric r.metrics metric}"
      s!"[REQ/{id}] crossSolver({runA} vs {runB} on {metric} ±{absTol}/{relTol}‰, mode={mode}): A=({sA}), B=({sB})"
  | .gciConverged id mode studyId targetRunId qoi fo maxGci allowM =>
      let found := match lookupGci p.gci studyId, lookupRun p.runs targetRunId with
        | some g, some tr =>
            s!"mode={g.mode}, unitsMatch={g.unitSystem == tr.unitSystem}, fineBound={g.fineBundleSha256 == tr.bundleSha256}, qoi={g.qoiKey}/{qoi}, fo={g.formalOrderMilli}/{fo}, h=[{g.h1Um},{g.h2Um},{g.h3Um}], f=[{g.f1Scaled},{g.f2Scaled},{g.f3Scaled}], gci={g.gciFinePermille}‰, status={repr g.status}"
        | none, _ => "study_missing"
        | _, none => s!"target_run_missing({targetRunId})"
      s!"[REQ/{id}] gciConverged({studyId} -> {targetRunId}, <= {maxGci}‰, allowMarginal={allowM}, mode={mode}): {found}"
  | .intervalUpperBound id mode runId metric limit allowedKinds =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r =>
            match lookupInterval r.intervals metric with
            | none => s!"mode={r.mode}, interval_missing"
            | some im =>
                let v := evalUpperBound im.toInterval limit
                s!"mode={r.mode}, val={im.nominal}±{im.halfWidth}, kind={im.uncertaintyKind.label}, prov={im.provenance.label}, verdict={repr v}, allowedKinds={allowedKinds.map UncertaintyKind.label}"
      s!"[REQ/{id}] intervalUpperBound({runId}.{metric} <= {limit}, mode={mode}): {found}"
  | .intervalLowerBound id mode runId metric limit allowedKinds =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r =>
            match lookupInterval r.intervals metric with
            | none => s!"mode={r.mode}, interval_missing"
            | some im =>
                let v := evalLowerBound im.toInterval limit
                s!"mode={r.mode}, val={im.nominal}±{im.halfWidth}, kind={im.uncertaintyKind.label}, prov={im.provenance.label}, verdict={repr v}, allowedKinds={allowedKinds.map UncertaintyKind.label}"
      s!"[REQ/{id}] intervalLowerBound({runId}.{metric} >= {limit}, mode={mode}): {found}"
  | .workingClearance id mode cid solverRunId expA expB gReqUm allowedKinds
      gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec =>
      let found := match lookupWorkingClearance p.workingClearances cid, lookupRun p.runs solverRunId with
        | none, _ => "working_clearance_missing"
        | some _, none => s!"solver_run_missing({solverRunId})"
        | some wc, some run =>
            let v := evalWorkingClearance wc gReqUm
            let shaBound := wc.fem.solverSha256 == run.primaryFileSha256 || wc.fem.solverSha256 == run.bundleSha256
            let partsExist := (expA ++ expB).all (hasPartVolumeKey p.cad)
            let orientOk := clearanceOrientationMatches wc.fem.sourceNsetA wc.fem.sourceNsetB wc.fem.sourceMethod wc.fem.sourceDirection wc.fem.sourceDirVec expNsetA expNsetB expClosureMode expDir expDirVec
            s!"mode={wc.fem.mode}/{run.mode}, run={solverRunId}({run.analysisKind.label}), femKind={wc.fem.analysisKind.label}, shaBound={shaBound}, cadPair=({wc.cad.groupA},{wc.cad.groupB}), femPair=({wc.fem.groupA},{wc.fem.groupB}), expPair=({expA},{expB}), partsExist={partsExist}, orientOk={orientOk}, gciStudy={gciStudyId}, liveDg={wc.fem.liveDgUm}um, g_work=[{wc.minUm},{wc.maxUm}]um (nom={wc.nominalUm}±{wc.fem.uNumUm}um) vs g_req={gReqUm}um, kind={wc.fem.uncertaintyKind.label}, verdict={repr v}, cadMatch={wc.cad.cadSha256 == p.cad.cadHash && wc.fem.cadSha256 == p.cad.cadHash}, femQual={wc.fem.femQualified}, allowedKinds={allowedKinds.map UncertaintyKind.label}"
      s!"[REQ/{id}] workingClearance({cid} -> {solverRunId} >= {gReqUm}um, mode={mode}): {found}"
  | .cadLowerBound id metric minVal =>
      s!"[REQ/{id}] cadLowerBound({metric} >= {minVal}): val={lookupMetric p.cad.measurements metric}"
  | .cadUpperBound id metric maxVal =>
      s!"[REQ/{id}] cadUpperBound({metric} <= {maxVal}): val={lookupMetric p.cad.measurements metric}"
  | .rkdPackage id _ pkgId rc =>
      match lookupRkd p.rkdPackages pkgId with
      | none => s!"[REQ/{id}] rkdPackage({pkgId}): package_missing"
      | some pkg =>
          let sub := diagnoseRkd rc p.cad.cadHash pkg
          s!"[REQ/{id}] rkdPackage({pkgId}) failed ({sub.length} issues): {String.intercalate "; " (sub.take 10)}"
  | .artifactBound id mode artId metric lo hi =>
      let found := match lookupArtifact p.artifacts artId with
        | none => "artifact_missing"
        | some a => s!"mode={a.mode}, val={fmtMetricBounds a.metrics metric}"
      s!"[REQ/{id}] artifactBound({artId}.{metric} in [{lo},{hi}], mode={mode}): {found}"
  | .externalCheckPassed id mode checkId expOwner expScope allowWarn reqItems allowedSkipped boundRkdId =>
      let found := match lookupExternalCheck p.externalChecks checkId with
        | none => "external_check_missing"
        | some ec =>
            s!"owner={ec.ownerTool}/{expOwner}, scope={ec.scope}/{expScope}, modes={ec.modesChecked}, ver={ec.toolVersion}, rev={ec.revision}, status={repr ec.status}, agentAssumption={ec.hasAgentAssumption}, skipped={ec.skippedChecks}, allowedSkipped={allowedSkipped}, reqItems={reqItems}, boundRkd={boundRkdId}"
      s!"[REQ/{id}] externalCheckPassed({checkId}, allowWarn={allowWarn}, mode={mode}): {found}"

def diagnosePackage (c : Charter) (p : EvidencePackage) : List String :=
  let charterErrs :=
    (checkObligation (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)") ++
    (checkObligation (allDistinctList (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs") ++
    (checkObligation (c.failedExperimentalReqs = [])
      s!"[CHARTER/HARDWARE] Failed physical hardware test(s): {c.failedExperimentalReqs}") ++
    (checkObligation (allDistinctList (c.vcrmEntries.map (·.reqId))) "[CHARTER/VCRM] Duplicate VCRM requirement IDs") ++
    (checkAll c.vcrmEntries (VcrmEntryValid p c.requirements c.vcrmBindings) fun e =>
      s!"[CHARTER/VCRM/{e.reqId}] Uncovered, mismatched target/criterion, unsupported metric, invalidly excluded, or failed VCRM requirement (mode={e.mode}, target={e.targetObject}, op={repr e.criterionOp}, stage={e.stage}, excluded={e.excluded}, importedFail={e.importedAnalysisFailed}, expFail={e.experimentalFailed})") ++
    (checkAll c.requiredModes (ModeHasRequirement c.requirements) fun ms =>
      s!"[CHARTER/MODE] Required {repr ms.kind} mode '{ms.name}' has no matching verification requirement")
  let cadErrs :=
    (checkObligation (isValidSha256Hex p.cad.cadHash = true) "[CAD] Invalid or missing STEP SHA-256 hash") ++
    (checkObligation (p.cad.volTolMilliMm3 ≤ c.maxVolTolMilliMm3)
      s!"[CAD] volTolMilliMm3={p.cad.volTolMilliMm3} exceeds Charter.maxVolTolMilliMm3={c.maxVolTolMilliMm3}") ++
    (checkObligation (p.cad.contactTolUm ≤ c.maxContactTolUm)
      s!"[CAD] contactTolUm={p.cad.contactTolUm} exceeds Charter.maxContactTolUm={c.maxContactTolUm}") ++
    (checkObligation (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)") ++
    (checkObligation (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids} (includes unclosed/stray shells)") ++
    (checkObligation (p.cad.booleanErrors = 0) s!"[CAD] booleanErrors={p.cad.booleanErrors} (OCCT common() failure)") ++
    (checkObligation (p.cad.collisions.length = p.cad.reportedCollisionCount)
      s!"[CAD] Truncated collision list: {p.cad.collisions.length} passed vs {p.cad.reportedCollisionCount} reported") ++
    (checkAll p.cad.collisions (CollisionAuthorized c.allowedCollisions) fun col =>
      s!"[CAD] Unauthorized collision ({col.partA}, {col.partB}) vol={col.volumeMilliMm3}e-3 mm^3") ++
    (checkAll p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
      s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)") ++
    (checkObligation (allDistinctList (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  let runErrs :=
    (checkObligation (allDistinctList (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs") ++
    (checkAll p.runs (RunIntegrity p.cad.cadHash) fun r =>
      s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex r.bundleSha256}, completed={r.runCompleted}, errs={r.solverErrors}")
  let gciErrs :=
    (checkObligation (allDistinctList (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies") ++
    (checkAll p.gci (GciIntegrity p.cad.cadHash) fun g =>
      s!"[GCI/INTEGRITY] {g.studyId}: fineCad={g.cadHash == p.cad.cadHash}, medCad={g.medCadHash == p.cad.cadHash}, coarseCad={g.coarseCadHash == p.cad.cadHash}, medOk={g.medCompleted && g.medErrors == 0}, coarseOk={g.coarseCompleted && g.coarseErrors == 0}, distinctValidHashes={isValidSha256Hex g.fineBundleSha256 && isValidSha256Hex g.medBundleSha256 && isValidSha256Hex g.coarseBundleSha256 && g.fineBundleSha256 != g.medBundleSha256 && g.medBundleSha256 != g.coarseBundleSha256 && g.fineBundleSha256 != g.coarseBundleSha256}")
  let rkdErrs :=
    checkObligation (allDistinctList (p.rkdPackages.map (·.packageId))) "[RKD] Duplicate packageId"
  let artErrs :=
    (checkObligation (allDistinctList (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId") ++
    (checkAll p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
      s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex a.artifactSha256}")
  let extErrs :=
    (checkObligation (allDistinctList (p.externalChecks.map (·.checkId))) "[EXTCHECK] Duplicate checkId") ++
    (checkAll p.externalChecks (ExternalCheckIntegrity p.cad.cadHash) fun ec =>
      s!"[EXTCHECK/INTEGRITY] {ec.checkId} ({ec.ownerTool} {ec.toolVersion} scope={ec.scope}): cadHashMatch={ec.cadHash == p.cad.cadHash}, envOk={ec.envelopeStatusOk}, noAgentAssump={!ec.hasAgentAssumption}, notDiag={ec.status != .diagnostic}, inShaValid={isValidSha256Hex ec.inputSha256}, repShaValid={isValidSha256Hex ec.reportSha256}")
  let wcErrs :=
    (checkObligation (allDistinctList (p.workingClearances.map (·.clearanceId))) "[CLEARANCE] Duplicate clearanceId") ++
    (checkAll p.workingClearances (WorkingClearanceIntegrity p.cad.cadHash) fun wc =>
      s!"[CLEARANCE/INTEGRITY] {wc.clearanceId}: cadShaMatch={wc.cad.cadSha256 == p.cad.cadHash}, femShaMatch={wc.fem.cadSha256 == p.cad.cadHash}, envOk={wc.cad.envelopeValid && wc.fem.envelopeValid}, femQual={wc.fem.femQualified}, noAgentAssump={wc.cad.provGCad.isQualified && wc.cad.provDgMfg.isQualified && wc.cad.provDgAsm.isQualified && wc.fem.provDgThermal.isQualified && wc.fem.provDgMech.isQualified && wc.fem.provUNum.isQualified}")
  let reqErrs :=
    checkAll c.requirements (RequirementSatisfied p) (describeReqFailure p)
  charterErrs ++ cadErrs ++ runErrs ++ gciErrs ++ rkdErrs ++ artErrs ++ extErrs ++ wcErrs ++ reqErrs

/-! ### Universal anti-gaming meta-theorems -/

/-- Triad 1.1 §3: No package with any failed physical hardware verification test (`experimental_status == "FAILED"` / `"FAIL"`)
    can EVER satisfy `QualifiedPackage` or `PackageIndeterminate`. -/
theorem qualified_forbids_failed_hardware_test (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) :
    c.failedExperimentalReqs = [] :=
  h.2.2.1

/-- Triad 1.2 §1 + Addendum 1.2.1 §A4 universal theorem: every mandatory (non-excluded) VCRM entry
    in a qualified package has zero imported/experimental failures, is semantically implied by its
    bound executable Charter `Requirement`(s) (matching mode, metric, and equal-or-tighter limit),
    and is backed by at least one kernel-satisfied `Requirement`. -/
theorem qualified_covers_all_mandatory_vcrm_ids (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (e : VcrmEntry) (he : e ∈ c.vcrmEntries)
    (hmand : e.excluded = false) :
    e.importedAnalysisFailed = false ∧
    e.experimentalFailed = false ∧
    vcrmCoveredSemantically p c.requirements c.vcrmBindings e = true ∧
    ∃ r ∈ c.requirements, reqCoversVcrmId c.vcrmBindings r e.reqId = true ∧ RequirementSatisfied p r := by
  have hv := h.2.2.2.2.1 e he
  unfold VcrmEntryValid at hv
  rw [hmand] at hv
  simp only [Bool.false_eq_true, ↓reduceIte] at hv
  rcases hv with ⟨_, hExp, hImp, hSem, r, hrMem, hCov⟩
  have hSat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 r hrMem
  exact ⟨hImp, hExp, hSem, r, hrMem, hCov, hSat⟩

/-- Every required `.physics` mode MUST be backed by an actually satisfied physical FEM/clearance requirement (never RKD/unit/CAD!). -/
theorem qualified_physics_modes_backed_by_solver_physics (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (m : String) (hm : ModeSpec.mk m .physics ∈ c.requiredModes) :
    ∃ req ∈ c.requirements, req.coversMode ⟨m, .physics⟩ ∧ RequirementSatisfied p req := by
  have ⟨req, hreq, hcov⟩ := h.2.2.2.2.2.1 ⟨m, .physics⟩ hm
  exact ⟨req, hreq, hcov, h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 req hreq⟩

/-- Every solver run and external artifact shares the exact live STEP SHA-256 and valid 64-hex digests. -/
theorem qualified_unifies_all_revisions (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (r : SolverRun) (hr : r ∈ p.runs)
    (a : ArtifactRecord) (ha : a ∈ p.artifacts) :
    r.cadHash = a.cadHash ∧ isValidSha256Hex r.bundleSha256 = true ∧ isValidSha256Hex a.artifactSha256 = true := by
  have hrI := h.2.2.2.2.2.2.2.2.1 r hr
  have haI := h.2.2.2.2.2.2.2.2.2.2.2.2.2.1 a ha
  exact ⟨hrI.1.trans haI.1.symm, hrI.2.1, haI.2.1⟩

/-- Every GCI requirement binds fine mesh & unitSystem to targetRun and proves non-zero fine QoI & non-tied grids. -/
theorem qualified_gci_bound_to_run_and_monotone (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (id mode studyId targetRunId qoi : String) (fo mg : Nat) (am : Bool)
    (hreq : Requirement.gciConverged id mode studyId targetRunId qoi fo mg am ∈ c.requirements) :
    ∃ g tr,
      lookupGci p.gci studyId = some g ∧
      lookupRun p.runs targetRunId = some tr ∧
      g.unitSystem = tr.unitSystem ∧
      g.fineBundleSha256 = tr.bundleSha256 ∧
      g.f1Scaled ≠ 0 ∧
      g.f2Scaled ≠ g.f1Scaled := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hg : lookupGci p.gci studyId with
  | none => rw [hg] at hsat; exact False.elim hsat
  | some g =>
    cases hr : lookupRun p.runs targetRunId with
    | none => rw [hg, hr] at hsat; exact False.elim hsat
    | some tr =>
      rw [hg, hr] at hsat
      have ⟨hf1, hne, _⟩ := gci_sound_forbids_tied_or_divergent g qoi fo mg am hsat.2.2.2.2
      exact ⟨g, tr, rfl, rfl, hsat.2.2.1, hsat.2.2.2.1, hf1, hne⟩

/-- A cross-solver requirement can never be satisfied by comparing the same solver or same bundle against itself. -/
theorem qualified_cross_solver_truly_independent (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode runA runB metric : String) (absTol relTol : Nat)
    (hreq : Requirement.crossSolver reqId mode runA runB metric absTol relTol ∈ c.requirements) :
    runA ≠ runB ∧
    ∃ rA rB, lookupRun p.runs runA = some rA ∧ lookupRun p.runs runB = some rB ∧
      rA.solver ≠ rB.solver ∧ rA.bundleSha256 ≠ rB.bundleSha256 := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  rcases hsat with ⟨hne, hrest⟩
  cases hA : lookupRun p.runs runA with
  | none => rw [hA] at hrest; exact False.elim hrest
  | some rA =>
    cases hB : lookupRun p.runs runB with
    | none => rw [hA, hB] at hrest; exact False.elim hrest
    | some rB =>
      rw [hA, hB] at hrest
      exact ⟨hne, rA, rB, rfl, rfl, hrest.2.2.1, hrest.2.2.2.1⟩

/-- No truncated collision list, boolean failure, or unauthorized CAD defect can slip through a qualified package. -/
theorem qualified_forbids_unauthorized_cad_defects (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) :
    p.cad.booleanErrors = 0 ∧
    p.cad.collisions.length = p.cad.reportedCollisionCount ∧
    (∀ col ∈ p.cad.collisions, CollisionAuthorized c.allowedCollisions col) ∧
    (∀ name ∈ p.cad.detachedParts, name ∈ c.allowedDetachedParts) :=
  let hc := h.2.2.2.2.2.2.1
  ⟨hc.2.2.2.2.2.1, hc.2.2.2.2.2.2.1, hc.2.2.2.2.2.2.2.1, hc.2.2.2.2.2.2.2.2.1⟩

/-- Every qualified `workingClearance` requirement guarantees CAD↔FEM STEP hash lock, part-pair match,
    admissible analysis kind, zero `agent_assumption`, authorized deterministic `UncertaintyKind`,
    and `g_true ≥ gReqUm` for EVERY value inside `[g_work_min, g_work_max]`. -/
theorem qualified_working_clearance_guaranteed (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode cid solverRunId : String) (expA expB : List String)
    (gReqUm : Int) (allowedKinds : List UncertaintyKind)
    (gciStudyId expNsetA expNsetB expClosureMode expDir : String) (expDirVec : RatVec3)
    (hreq : Requirement.workingClearance reqId mode cid solverRunId expA expB gReqUm allowedKinds
              gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec ∈ c.requirements) :
    ∃ wc run,
      lookupWorkingClearance p.workingClearances cid = some wc ∧
      lookupRun p.runs solverRunId = some run ∧
      wc.cad.cadSha256 = wc.fem.cadSha256 ∧
      wc.cad.cadSha256 = p.cad.cadHash ∧
      groupPairMatches wc.cad.groupA wc.cad.groupB expA expB ∧
      groupPairMatches wc.fem.groupA wc.fem.groupB expA expB ∧
      (wc.fem.analysisKind = .thermoMechanical ∨ (wc.fem.dgThermalUm = 0 ∧ wc.fem.analysisKind = .static)) ∧
      wc.cad.provGCad ≠ .agentAssumption ∧
      wc.cad.provDgMfg ≠ .agentAssumption ∧
      wc.cad.provDgAsm ≠ .agentAssumption ∧
      wc.fem.provDgThermal ≠ .agentAssumption ∧
      wc.fem.provDgMech ≠ .agentAssumption ∧
      wc.fem.provUNum ≠ .agentAssumption ∧
      wc.fem.uncertaintyKind ∈ allowedKinds ∧
      wc.fem.uncertaintyKind.isDeterministicBound = true ∧
      (∀ gTrue : Int, wc.minUm ≤ gTrue ∧ gTrue ≤ wc.maxUm → gTrue ≥ gReqUm) := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hwc : lookupWorkingClearance p.workingClearances cid with
  | none => rw [hwc] at hsat; exact False.elim hsat
  | some wc =>
    cases hrun : lookupRun p.runs solverRunId with
    | none => rw [hwc, hrun] at hsat; exact False.elim hsat
    | some run =>
      rw [hwc, hrun] at hsat
      have hsound := working_clearance_proved_sound p.cad.cadHash wc mode expA expB gReqUm allowedKinds hsat.1
      exact ⟨wc, run, rfl, rfl, hsound⟩

/-- Triad 1.1 §§1–2 anti-part-swap & anti-modal-swap theorem:
    every qualified `workingClearance` is cryptographically bound to a verified `SolverRun` matching
    `mode`, `solverSha256`, and `analysisKind`, forbids `.modal`/`.thermal`/`.buckling`/`.unknown`,
    matches the Charter's `(expA, expB)` part pair on BOTH CAD and FEM, and verifies every part exists
    in live STEP `CadEvidence.measurements`! -/
theorem qualified_working_clearance_bound_to_verified_run_and_pair (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode cid solverRunId : String) (expA expB : List String)
    (gReqUm : Int) (allowedKinds : List UncertaintyKind)
    (gciStudyId expNsetA expNsetB expClosureMode expDir : String) (expDirVec : RatVec3)
    (hreq : Requirement.workingClearance reqId mode cid solverRunId expA expB gReqUm allowedKinds
              gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec ∈ c.requirements) :
    ∃ wc run,
      lookupWorkingClearance p.workingClearances cid = some wc ∧
      lookupRun p.runs solverRunId = some run ∧
      run.mode = mode ∧
      (wc.fem.solverSha256 = run.primaryFileSha256 ∨ wc.fem.solverSha256 = run.bundleSha256) ∧
      run.analysisKind = wc.fem.analysisKind ∧
      run.analysisKind ≠ .modal ∧
      run.analysisKind ≠ .thermal ∧
      run.analysisKind ≠ .buckling ∧
      run.analysisKind ≠ .unknown ∧
      groupPairMatches wc.cad.groupA wc.cad.groupB expA expB ∧
      groupPairMatches wc.fem.groupA wc.fem.groupB expA expB ∧
      (∀ part ∈ expA ++ expB, hasPartVolumeKey p.cad part = true) := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hwc : lookupWorkingClearance p.workingClearances cid with
  | none => rw [hwc] at hsat; exact False.elim hsat
  | some wc =>
    cases hrun : lookupRun p.runs solverRunId with
    | none => rw [hwc, hrun] at hsat; exact False.elim hsat
    | some run =>
      rw [hwc, hrun] at hsat
      rcases hsat with ⟨hSound, hMode, hSha, hAkEq, hParts, _, _⟩
      have hProved := working_clearance_proved_sound p.cad.cadHash wc mode expA expB gReqUm allowedKinds hSound
      rcases hProved with ⟨_, _, hPairCad, hPairFem, hAk, _⟩
      have hNeModal : run.analysisKind ≠ .modal := by
        rw [hAkEq]; rcases hAk with htm | ⟨_, hst⟩
        · rw [htm]; decide
        · rw [hst]; decide
      have hNeThermal : run.analysisKind ≠ .thermal := by
        rw [hAkEq]; rcases hAk with htm | ⟨_, hst⟩
        · rw [htm]; decide
        · rw [hst]; decide
      have hNeBuckling : run.analysisKind ≠ .buckling := by
        rw [hAkEq]; rcases hAk with htm | ⟨_, hst⟩
        · rw [htm]; decide
        · rw [hst]; decide
      have hNeUnknown : run.analysisKind ≠ .unknown := by
        rw [hAkEq]; rcases hAk with htm | ⟨_, hst⟩
        · rw [htm]; decide
        · rw [hst]; decide
      exact ⟨wc, run, rfl, rfl, hMode, hSha, hAkEq, hNeModal, hNeThermal, hNeBuckling, hNeUnknown,
        hPairCad, hPairFem, hParts⟩

/-- Triad 1.1 §7 (Q1/Q2/Q7) + Triad 1.2 §7.2 universal theorem:
    every qualified `workingClearance` satisfies Charter NSET/RatVec3 orientation, enforces
    `dgThermalUm + dgMechUm ≥ liveDgUm`, and when `uncertaintyKind = .gciBound`, proves
    `uNumUm ≥ g.gciFineAbsUmCeil > 0` from the live 3-mesh `GciRawStudy` bound to `run`! -/
theorem qualified_working_clearance_gci_and_orientation_sound (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode cid solverRunId : String) (expA expB : List String)
    (gReqUm : Int) (allowedKinds : List UncertaintyKind)
    (gciStudyId expNsetA expNsetB expClosureMode expDir : String) (expDirVec : RatVec3)
    (hreq : Requirement.workingClearance reqId mode cid solverRunId expA expB gReqUm allowedKinds
              gciStudyId expNsetA expNsetB expClosureMode expDir expDirVec ∈ c.requirements) :
    ∃ wc run,
      lookupWorkingClearance p.workingClearances cid = some wc ∧
      lookupRun p.runs solverRunId = some run ∧
      wc.fem.dgThermalUm + wc.fem.dgMechUm ≥ wc.fem.liveDgUm ∧
      WorkingClearanceOrientationBound wc expNsetA expNsetB expClosureMode expDir expDirVec ∧
      (wc.fem.uncertaintyKind = .gciBound →
        ∃ g, lookupGci p.gci gciStudyId = some g ∧
          g.fineBundleSha256 = run.bundleSha256 ∧
          gciQoiMatchesClearance g.qoiMethod g.qoiNsetA g.qoiNsetB g.qoiDirVec expNsetA expNsetB expClosureMode expDir expDirVec = true ∧
          g.status = .pass ∧
          g.gciFineAbsUmCeil > 0 ∧
          wc.fem.uNumUm ≥ Int.ofNat g.gciFineAbsUmCeil) := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hwc : lookupWorkingClearance p.workingClearances cid with
  | none => rw [hwc] at hsat; exact False.elim hsat
  | some wc =>
    cases hrun : lookupRun p.runs solverRunId with
    | none => rw [hwc, hrun] at hsat; exact False.elim hsat
    | some run =>
      rw [hwc, hrun] at hsat
      rcases hsat with ⟨hSound, _, _, _, _, hOrient, hGci⟩
      have hLive : wc.fem.dgThermalUm + wc.fem.dgMechUm ≥ wc.fem.liveDgUm :=
        hSound.1.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.1
      refine ⟨wc, run, rfl, rfl, hLive, hOrient, ?_⟩
      intro hKind
      unfold WorkingClearanceGciBound at hGci
      have hNotNe : ¬ (wc.fem.uncertaintyKind ≠ .gciBound) := fun hne => hne hKind
      rw [ite_eq_right_iff.mpr (fun h => absurd h hNotNe)] at hGci
      rcases hGci with ⟨_, hMatch⟩
      cases hg : lookupGci p.gci gciStudyId with
      | none => rw [hg] at hMatch; exact False.elim hMatch
      | some g =>
        rw [hg] at hMatch
        rcases hMatch with ⟨_, _, hFineSha, hQoi, _, _, _, _, _, _, _, _, _, _, _, hPass, hCert, _, _, hBound⟩
        have hPos : g.gciFineAbsUmCeil > 0 := by
          unfold GciPrimaryCertSound at hCert
          have hBr := hCert.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2
          split at hBr
          · rcases hBr.2.2.2.2 with hFalse | ⟨hGt, _⟩
            · exact absurd hFalse (by decide)
            · exact hGt
          · rcases hBr.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 with hFalse | ⟨hGt, _⟩
            · exact absurd hFalse (by decide)
            · exact hGt
        exact ⟨g, rfl, hFineSha, hQoi, hPass, hPos, hBound⟩

/-- Triad 1.1 §2.2 anti-modal-swap theorem for thermal bounds:
    no modal or unknown solver run can satisfy a temperature upper bound (`max_temp_mK`). -/
theorem qualified_thermal_bound_forbids_modal_or_unknown (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode runId : String) (maxVal : Int)
    (hreq : Requirement.runUpperBound reqId mode runId "max_temp_mK" maxVal ∈ c.requirements) :
    ∃ r, lookupRun p.runs runId = some r ∧
      (r.analysisKind = .thermal ∨ r.analysisKind = .thermoMechanical) ∧
      r.analysisKind ≠ .modal ∧ r.analysisKind ≠ .unknown := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hr : lookupRun p.runs runId with
  | none => rw [hr] at hsat; exact False.elim hsat
  | some r =>
    rw [hr] at hsat
    have hAk := hsat.2.1
    cases hkind : r.analysisKind <;> simp [metricAllowedForRun, metricAllowedForAnalysisKind, strStartsWith, hkind] at hAk
    · exact ⟨r, rfl, Or.inl hkind, by rw [hkind]; decide, by rw [hkind]; decide⟩
    · exact ⟨r, rfl, Or.inr hkind, by rw [hkind]; decide, by rw [hkind]; decide⟩

/-- Every qualified `externalCheckPassed` requirement proves exact owner/scope/mode content match,
    zero `agent_assumption`, no unauthorized `skipped_checks`, and valid `triad_envelope.v1`. -/
theorem qualified_external_check_content_verified (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode checkId expOwner expScope : String) (allowWarn : Bool)
    (reqItems allowedSkipped : List String) (boundRkdId : String)
    (hreq : Requirement.externalCheckPassed reqId mode checkId expOwner expScope allowWarn reqItems allowedSkipped boundRkdId ∈ c.requirements) :
    ∃ ec,
      lookupExternalCheck p.externalChecks checkId = some ec ∧
      ec.ownerTool = expOwner ∧
      ec.scope = expScope ∧
      (mode ∈ ec.modesChecked ∨ (isModeAgnosticScope expScope = true ∧ ec.modesChecked = [])) ∧
      ec.hasAgentAssumption = false ∧
      (∀ s ∈ ec.skippedChecks, s ∈ allowedSkipped) ∧
      (∀ item ∈ reqItems, item ∈ ec.checkedItems ∧ item ∉ ec.skippedChecks) ∧
      CheckStatusAllowed allowWarn ec.status ∧
      SsotInputBoundToRkd p.rkdPackages boundRkdId ec := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hec : lookupExternalCheck p.externalChecks checkId with
  | none => rw [hec] at hsat; exact False.elim hsat
  | some ec =>
    rw [hec] at hsat
    exact ⟨ec, rfl, hsat⟩

/-- Disjointness of `INDETERMINATE` and `PROVED`: a package proved `PackageIndeterminate`
    can NEVER simultaneously be `QualifiedPackage`. -/
theorem package_indeterminate_implies_not_qualified (c : Charter) (p : EvidencePackage)
    (hInd : PackageIndeterminate c p) : ¬ QualifiedPackage c p := by
  intro hQual
  have ⟨req, hmem, hReqInd⟩ := hInd.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2
  have hReqSat := hQual.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2.2 req hmem
  cases req with
  | intervalUpperBound _ _ runId metric limit _ =>
    dsimp only [RequirementIndeterminate] at hReqInd
    dsimp only [RequirementSatisfied] at hReqSat
    cases hr : lookupRun p.runs runId with
    | none => rw [hr] at hReqInd; exact False.elim hReqInd
    | some r =>
      rw [hr] at hReqInd hReqSat
      dsimp only at hReqInd hReqSat
      cases him : lookupInterval r.intervals metric with
      | none => rw [him] at hReqInd; exact False.elim hReqInd.2.2.2
      | some im =>
        rw [him] at hReqInd hReqSat
        dsimp only at hReqInd hReqSat
        have h1 := hReqInd.2.2.2.2.2
        have h2 := hReqSat.2.2.2.2.2
        rw [h1] at h2; cases h2
  | intervalLowerBound _ _ runId metric limit _ =>
    dsimp only [RequirementIndeterminate] at hReqInd
    dsimp only [RequirementSatisfied] at hReqSat
    cases hr : lookupRun p.runs runId with
    | none => rw [hr] at hReqInd; exact False.elim hReqInd
    | some r =>
      rw [hr] at hReqInd hReqSat
      dsimp only at hReqInd hReqSat
      cases him : lookupInterval r.intervals metric with
      | none => rw [him] at hReqInd; exact False.elim hReqInd.2.2.2
      | some im =>
        rw [him] at hReqInd hReqSat
        dsimp only at hReqInd hReqSat
        have h1 := hReqInd.2.2.2.2.2
        have h2 := hReqSat.2.2.2.2.2
        rw [h1] at h2; cases h2
  | workingClearance _ _ cid solverRunId _ _ gReqUm _ _ _ _ _ _ _ =>
    dsimp only [RequirementIndeterminate] at hReqInd
    dsimp only [RequirementSatisfied] at hReqSat
    cases hwc : lookupWorkingClearance p.workingClearances cid with
    | none => rw [hwc] at hReqInd; exact False.elim hReqInd
    | some wc =>
      cases hrun : lookupRun p.runs solverRunId with
      | none => rw [hwc, hrun] at hReqInd; exact False.elim hReqInd
      | some run =>
        rw [hwc, hrun] at hReqInd hReqSat
        have h1 := hReqInd.1.2.2.2.2.2.2.2.2
        have h2 := hReqSat.1.2.2.2.2.2.2.2.2
        rw [h1] at h2; cases h2
  | _ => exact False.elim hReqInd

/-! ### Exact diagnostic completeness & soundness theorem -/

private theorem checkObligation_nil_iff (P : Prop) [inst : Decidable P] (msg : String) :
    checkObligation P msg = [] ↔ P := by
  unfold checkObligation
  cases inst with
  | isTrue hp => exact Iff.intro (fun _ => hp) (fun _ => rfl)
  | isFalse hnp => exact Iff.intro (fun h => by cases h) (fun hp => absurd hp hnp)

private theorem checkAll_nil_iff {α : Type} (xs : List α) (P : α → Prop)
    [inst : ∀ x, Decidable (P x)] (msg : α → String) :
    checkAll xs P msg = [] ↔ ∀ x ∈ xs, P x := by
  induction xs with
  | nil => exact Iff.intro (fun _ _ hx => by cases hx) (fun _ => rfl)
  | cons a as ih =>
    unfold checkAll decide
    cases inst a with
    | isTrue ha =>
      exact Iff.intro
        (fun hnil x hx => by
          cases hx with
          | head => exact ha
          | tail _ hmem => exact ih.mp hnil x hmem)
        (fun hall => ih.mpr (fun x hx => hall x (List.Mem.tail a hx)))
    | isFalse hna =>
      exact Iff.intro
        (fun hnil => by cases hnil)
        (fun hall => absurd (hall a (List.Mem.head as)) hna)

private theorem append_nil_iff {α : Type} (a b : List α) :
    a ++ b = [] ↔ a = [] ∧ b = [] := by
  cases a with
  | nil => exact Iff.intro (fun hb => ⟨rfl, hb⟩) (fun ⟨_, hb⟩ => hb)
  | cons _ _ => exact Iff.intro (fun h => by cases h) (fun ⟨h, _⟩ => by cases h)

private theorem append_iff {α : Type} {a b : List α} {P Q : Prop}
    (ha : a = [] ↔ P) (hb : b = [] ↔ Q) :
    (a ++ b = []) ↔ (P ∧ Q) :=
  Iff.intro
    (fun h => let ⟨h1, h2⟩ := (append_nil_iff a b).mp h; ⟨ha.mp h1, hb.mp h2⟩)
    (fun ⟨hp, hq⟩ => (append_nil_iff a b).mpr ⟨ha.mpr hp, hb.mpr hq⟩)

/-- COMPLETENESS & SOUNDNESS OF DIAGNOSTICS: `diagnosePackage c p = [] ↔ QualifiedPackage c p`. -/
theorem diagnose_iff_qualified (c : Charter) (p : EvidencePackage) :
    diagnosePackage c p = [] ↔ QualifiedPackage c p := by
  unfold diagnosePackage QualifiedPackage CadIntegrity
  have hcharter :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (checkObligation_nil_iff (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)")
              (checkObligation_nil_iff (allDistinctList (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs"))
            (checkObligation_nil_iff (c.failedExperimentalReqs = [])
              s!"[CHARTER/HARDWARE] Failed physical hardware test(s): {c.failedExperimentalReqs}"))
          (checkObligation_nil_iff (allDistinctList (c.vcrmEntries.map (·.reqId))) "[CHARTER/VCRM] Duplicate VCRM requirement IDs"))
        (checkAll_nil_iff c.vcrmEntries (VcrmEntryValid p c.requirements c.vcrmBindings) fun e =>
          s!"[CHARTER/VCRM/{e.reqId}] Uncovered, mismatched target/criterion, unsupported metric, invalidly excluded, or failed VCRM requirement (mode={e.mode}, target={e.targetObject}, op={repr e.criterionOp}, stage={e.stage}, excluded={e.excluded}, importedFail={e.importedAnalysisFailed}, expFail={e.experimentalFailed})"))
      (checkAll_nil_iff c.requiredModes (ModeHasRequirement c.requirements) fun ms =>
        s!"[CHARTER/MODE] Required {repr ms.kind} mode '{ms.name}' has no matching verification requirement")
  have hcad :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (append_iff
                (append_iff
                  (append_iff
                    (append_iff
                      (checkObligation_nil_iff (isValidSha256Hex p.cad.cadHash = true) "[CAD] Invalid or missing STEP SHA-256 hash")
                      (checkObligation_nil_iff (p.cad.volTolMilliMm3 ≤ c.maxVolTolMilliMm3)
                        s!"[CAD] volTolMilliMm3={p.cad.volTolMilliMm3} exceeds Charter.maxVolTolMilliMm3={c.maxVolTolMilliMm3}"))
                    (checkObligation_nil_iff (p.cad.contactTolUm ≤ c.maxContactTolUm)
                      s!"[CAD] contactTolUm={p.cad.contactTolUm} exceeds Charter.maxContactTolUm={c.maxContactTolUm}"))
                  (checkObligation_nil_iff (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)"))
                (checkObligation_nil_iff (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids} (includes unclosed/stray shells)"))
              (checkObligation_nil_iff (p.cad.booleanErrors = 0) s!"[CAD] booleanErrors={p.cad.booleanErrors} (OCCT common() failure)"))
            (checkObligation_nil_iff (p.cad.collisions.length = p.cad.reportedCollisionCount)
              s!"[CAD] Truncated collision list: {p.cad.collisions.length} passed vs {p.cad.reportedCollisionCount} reported"))
          (checkAll_nil_iff p.cad.collisions (CollisionAuthorized c.allowedCollisions) fun col =>
            s!"[CAD] Unauthorized collision ({col.partA}, {col.partB}) vol={col.volumeMilliMm3}e-3 mm^3"))
        (checkAll_nil_iff p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
          s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)"))
      (checkObligation_nil_iff (allDistinctList (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  have hrun :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs")
      (checkAll_nil_iff p.runs (RunIntegrity p.cad.cadHash) fun r =>
        s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex r.bundleSha256}, completed={r.runCompleted}, errs={r.solverErrors}")
  have hgci :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies")
      (checkAll_nil_iff p.gci (GciIntegrity p.cad.cadHash) fun g =>
        s!"[GCI/INTEGRITY] {g.studyId}: fineCad={g.cadHash == p.cad.cadHash}, medCad={g.medCadHash == p.cad.cadHash}, coarseCad={g.coarseCadHash == p.cad.cadHash}, medOk={g.medCompleted && g.medErrors == 0}, coarseOk={g.coarseCompleted && g.coarseErrors == 0}, distinctValidHashes={isValidSha256Hex g.fineBundleSha256 && isValidSha256Hex g.medBundleSha256 && isValidSha256Hex g.coarseBundleSha256 && g.fineBundleSha256 != g.medBundleSha256 && g.medBundleSha256 != g.coarseBundleSha256 && g.fineBundleSha256 != g.coarseBundleSha256}")
  have hrkd :=
    checkObligation_nil_iff (allDistinctList (p.rkdPackages.map (·.packageId))) "[RKD] Duplicate packageId"
  have hart :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId")
      (checkAll_nil_iff p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
        s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex a.artifactSha256}")
  have hext :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.externalChecks.map (·.checkId))) "[EXTCHECK] Duplicate checkId")
      (checkAll_nil_iff p.externalChecks (ExternalCheckIntegrity p.cad.cadHash) fun ec =>
        s!"[EXTCHECK/INTEGRITY] {ec.checkId} ({ec.ownerTool} {ec.toolVersion} scope={ec.scope}): cadHashMatch={ec.cadHash == p.cad.cadHash}, envOk={ec.envelopeStatusOk}, noAgentAssump={!ec.hasAgentAssumption}, notDiag={ec.status != .diagnostic}, inShaValid={isValidSha256Hex ec.inputSha256}, repShaValid={isValidSha256Hex ec.reportSha256}")
  have hwc :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.workingClearances.map (·.clearanceId))) "[CLEARANCE] Duplicate clearanceId")
      (checkAll_nil_iff p.workingClearances (WorkingClearanceIntegrity p.cad.cadHash) fun wc =>
        s!"[CLEARANCE/INTEGRITY] {wc.clearanceId}: cadShaMatch={wc.cad.cadSha256 == p.cad.cadHash}, femShaMatch={wc.fem.cadSha256 == p.cad.cadHash}, envOk={wc.cad.envelopeValid && wc.fem.envelopeValid}, femQual={wc.fem.femQualified}, noAgentAssump={wc.cad.provGCad.isQualified && wc.cad.provDgMfg.isQualified && wc.cad.provDgAsm.isQualified && wc.fem.provDgThermal.isQualified && wc.fem.provDgMech.isQualified && wc.fem.provUNum.isQualified}")
  have hreq :=
    checkAll_nil_iff c.requirements (RequirementSatisfied p) (describeReqFailure p)
  have hall :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (append_iff
                (append_iff
                  (append_iff hcharter hcad)
                  hrun)
                hgci)
              hrkd)
            hart)
          hext)
        hwc)
      hreq
  refine Iff.intro (fun h => ?_) (fun h => ?_)
  · rcases hall.mp h with
      ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, hhw⟩, hv1⟩, hv2⟩, h3⟩, ⟨⟨⟨⟨⟨⟨⟨⟨⟨hc1, hc2⟩, hc3⟩, hc4⟩, hc5⟩, hc6⟩, hc7⟩, hc8⟩, hc9⟩, hc10⟩⟩,
          ⟨h5, h6⟩⟩, ⟨h7, h8⟩⟩, h9⟩, ⟨h10, h11⟩⟩, ⟨he1, he2⟩⟩, ⟨hw1, hw2⟩⟩, h12⟩
    exact ⟨h1, h2, hhw, hv1, hv2, h3, ⟨hc1, hc2, hc3, hc4, hc5, hc6, hc7, hc8, hc9, hc10⟩, h5, h6, h7, h8, h9, h10, h11, he1, he2, hw1, hw2, h12⟩
  · rcases h with
      ⟨h1, h2, hhw, hv1, hv2, h3, ⟨hc1, hc2, hc3, hc4, hc5, hc6, hc7, hc8, hc9, hc10⟩, h5, h6, h7, h8, h9, h10, h11, he1, he2, hw1, hw2, h12⟩
    exact hall.mpr
      ⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, hhw⟩, hv1⟩, hv2⟩, h3⟩, ⟨⟨⟨⟨⟨⟨⟨⟨⟨hc1, hc2⟩, hc3⟩, hc4⟩, hc5⟩, hc6⟩, hc7⟩, hc8⟩, hc9⟩, hc10⟩⟩,
          ⟨h5, h6⟩⟩, ⟨h7, h8⟩⟩, h9⟩, ⟨h10, h11⟩⟩, ⟨he1, he2⟩⟩, ⟨hw1, hw2⟩⟩, h12⟩

end EngCert
