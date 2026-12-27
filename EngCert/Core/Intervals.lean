/-
  EngCert.Core.Intervals — Certified 3-valued interval qualification, typed uncertainty,
  provenance guards, and cross-disciplinary Working Clearance proof (`working_clearance.v1`).

  Triad 1.0 guarantees (0 sorryAx, 0 ofReduceBool, zero Mathlib):
    1. Explicit `UncertaintyKind` enum (`intervalBound | gciBound | sensitivityBound |
       statisticalCi | empiricalSpread`) — distinct uncertainty semantics are NEVER conflated.
    2. Explicit `ProvenanceKind` enum matching Triad 1.0 §2 — `agentAssumption` can NEVER
       pass a qualification gate.
    3. Exact 3-valued `IntervalVerdict` (`proved | indeterminate | refuted`) with universal
       soundness & straddling theorems for upper/lower bounds and interval arithmetic.
    4. Cross-disciplinary `working_clearance.v1` proof combining `MechDfX` CAD/tolerance stack
       and `FEMis` thermal/mechanical deformation + numerical uncertainty in exact micrometers:
         g_work_min_um = g_cad_min_um - dg_mfg_um - dg_asm_um - dg_thermal_um - dg_mech_um - u_num_um
         g_work_max_um = g_cad_min_um - dg_mfg_um - dg_asm_um - dg_thermal_um - dg_mech_um + u_num_um
       enforcing matching `cad_sha256`, non-negative penalties, no `agent_assumption`,
       `QUALIFIED` FEM status, and Charter-whitelisted `UncertaintyKind`.
-/
import EngCert.Core.Physics

namespace EngCert.Core

/-- Canonical uncertainty semantics (Triad 1.0 §7 / §8). Never auto-equated across kinds. -/
inductive UncertaintyKind where
  | intervalBound
  | gciBound
  | sensitivityBound
  | statisticalCi
  | empiricalSpread
  deriving Repr, DecidableEq

def UncertaintyKind.label : UncertaintyKind → String
  | .intervalBound    => "interval_bound"
  | .gciBound         => "gci_bound"
  | .sensitivityBound => "sensitivity_bound"
  | .statisticalCi    => "statistical_ci"
  | .empiricalSpread  => "empirical_spread"

/-- Deterministic numerical/guaranteed bounds vs statistical/empirical spreads. -/
def UncertaintyKind.isDeterministicBound : UncertaintyKind → Bool
  | .intervalBound    => true
  | .gciBound         => true
  | .sensitivityBound => true
  | .statisticalCi    => false
  | .empiricalSpread  => false

/-- Canonical parameter provenance (Triad 1.0 §2). -/
inductive ProvenanceKind where
  | measuredCad
  | extractedDrawing
  | catalogDatasheet
  | computedSolver
  | confirmedEngineer
  | agentAssumption
  deriving Repr, DecidableEq

def ProvenanceKind.label : ProvenanceKind → String
  | .measuredCad       => "measured_cad"
  | .extractedDrawing  => "extracted_drawing"
  | .catalogDatasheet  => "catalog_datasheet"
  | .computedSolver    => "computed_solver"
  | .confirmedEngineer => "confirmed_engineer"
  | .agentAssumption   => "agent_assumption"

/-- `agent_assumption` can NEVER pass qualification without explicit engineer confirmation. -/
def ProvenanceKind.isQualified : ProvenanceKind → Bool
  | .agentAssumption => false
  | _                => true

/-- 3-valued interval qualification verdict (Triad 1.0 §1, §7, §8). -/
inductive IntervalVerdict where
  | proved
  | indeterminate
  | refuted
  deriving Repr, DecidableEq

/-- Exact integer interval `[nominal - halfWidth, nominal + halfWidth]` tagged by `UncertaintyKind`. -/
structure IntervalValue where
  nominal   : Int
  halfWidth : Nat
  kind      : UncertaintyKind
  deriving Repr, DecidableEq

def IntervalValue.lower (iv : IntervalValue) : Int :=
  iv.nominal - (iv.halfWidth : Int)

def IntervalValue.upper (iv : IntervalValue) : Int :=
  iv.nominal + (iv.halfWidth : Int)

def IntervalValue.contains (iv : IntervalValue) (x : Int) : Prop :=
  iv.lower ≤ x ∧ x ≤ iv.upper

/-- Add two intervals ONLY when they share the exact same `UncertaintyKind` (prevents conflation!). -/
def IntervalValue.add (a b : IntervalValue) : Option IntervalValue :=
  if a.kind == b.kind then
    some { nominal := a.nominal + b.nominal, halfWidth := a.halfWidth + b.halfWidth, kind := a.kind }
  else none

/-- Subtract two intervals ONLY when they share the exact same `UncertaintyKind` (prevents conflation!). -/
def IntervalValue.sub (a b : IntervalValue) : Option IntervalValue :=
  if a.kind == b.kind then
    some { nominal := a.nominal - b.nominal, halfWidth := a.halfWidth + b.halfWidth, kind := a.kind }
  else none

/-- 3-valued upper-bound check: `x ≤ limit` over `[nominal - halfWidth, nominal + halfWidth]`.
    Example (`T ≤ 70 K`): `65 ± 2` → `.proved`, `69 ± 2` → `.indeterminate`, `74 ± 2` → `.refuted`. -/
def evalUpperBound (iv : IntervalValue) (limit : Int) : IntervalVerdict :=
  if iv.upper ≤ limit then .proved
  else if iv.lower > limit then .refuted
  else .indeterminate

/-- 3-valued lower-bound check: `x ≥ limit` over `[nominal - halfWidth, nominal + halfWidth]`. -/
def evalLowerBound (iv : IntervalValue) (limit : Int) : IntervalVerdict :=
  if iv.lower ≥ limit then .proved
  else if iv.upper < limit then .refuted
  else .indeterminate

/-! ### Universal interval soundness & arithmetic enclosure theorems -/

theorem evalUpperBound_proved_sound (iv : IntervalValue) (limit : Int)
    (h : evalUpperBound iv limit = .proved) :
    ∀ x : Int, iv.contains x → x ≤ limit := by
  intro x hx
  unfold evalUpperBound at h
  unfold IntervalValue.contains IntervalValue.lower IntervalValue.upper at *
  split at h
  · omega
  · split at h <;> cases h

theorem evalUpperBound_refuted_sound (iv : IntervalValue) (limit : Int)
    (h : evalUpperBound iv limit = .refuted) :
    ∀ x : Int, iv.contains x → ¬ (x ≤ limit) := by
  intro x hx
  unfold evalUpperBound at h
  unfold IntervalValue.contains IntervalValue.lower IntervalValue.upper at *
  split at h
  · cases h
  · split at h
    · omega
    · cases h

theorem evalUpperBound_indeterminate_straddles (iv : IntervalValue) (limit : Int)
    (h : evalUpperBound iv limit = .indeterminate) :
    (∃ x : Int, iv.contains x ∧ x ≤ limit) ∧ (∃ y : Int, iv.contains y ∧ ¬ (y ≤ limit)) := by
  unfold evalUpperBound at h
  split at h
  · cases h
  · split at h
    · cases h
    · refine ⟨⟨iv.lower, ?_, ?_⟩, ⟨iv.upper, ?_, ?_⟩⟩
      · simp only [IntervalValue.contains, IntervalValue.lower, IntervalValue.upper]; omega
      · simp only [IntervalValue.lower, IntervalValue.upper] at *; omega
      · simp only [IntervalValue.contains, IntervalValue.lower, IntervalValue.upper]; omega
      · simp only [IntervalValue.lower, IntervalValue.upper] at *; omega

theorem evalLowerBound_proved_sound (iv : IntervalValue) (limit : Int)
    (h : evalLowerBound iv limit = .proved) :
    ∀ x : Int, iv.contains x → x ≥ limit := by
  intro x hx
  unfold evalLowerBound at h
  unfold IntervalValue.contains IntervalValue.lower IntervalValue.upper at *
  split at h
  · omega
  · split at h <;> cases h

theorem evalLowerBound_refuted_sound (iv : IntervalValue) (limit : Int)
    (h : evalLowerBound iv limit = .refuted) :
    ∀ x : Int, iv.contains x → ¬ (x ≥ limit) := by
  intro x hx
  unfold evalLowerBound at h
  unfold IntervalValue.contains IntervalValue.lower IntervalValue.upper at *
  split at h
  · cases h
  · split at h
    · omega
    · cases h

theorem evalLowerBound_indeterminate_straddles (iv : IntervalValue) (limit : Int)
    (h : evalLowerBound iv limit = .indeterminate) :
    (∃ x : Int, iv.contains x ∧ x ≥ limit) ∧ (∃ y : Int, iv.contains y ∧ ¬ (y ≥ limit)) := by
  unfold evalLowerBound at h
  split at h
  · cases h
  · split at h
    · cases h
    · refine ⟨⟨iv.upper, ?_, ?_⟩, ⟨iv.lower, ?_, ?_⟩⟩
      · simp only [IntervalValue.contains, IntervalValue.lower, IntervalValue.upper]; omega
      · simp only [IntervalValue.lower, IntervalValue.upper] at *; omega
      · simp only [IntervalValue.contains, IntervalValue.lower, IntervalValue.upper]; omega
      · simp only [IntervalValue.lower, IntervalValue.upper] at *; omega

theorem interval_add_encloses (a b iv : IntervalValue) (x y : Int)
    (hadd : a.add b = some iv) (hx : a.contains x) (hy : b.contains y) :
    iv.contains (x + y) ∧ iv.kind = a.kind := by
  unfold IntervalValue.add at hadd
  split at hadd
  · cases hadd
    refine ⟨?_, rfl⟩
    simp only [IntervalValue.contains, IntervalValue.lower, IntervalValue.upper] at hx hy ⊢
    omega
  · cases hadd

theorem interval_sub_encloses (a b iv : IntervalValue) (x y : Int)
    (hsub : a.sub b = some iv) (hx : a.contains x) (hy : b.contains y) :
    iv.contains (x - y) ∧ iv.kind = a.kind := by
  unfold IntervalValue.sub at hsub
  split at hsub
  · cases hsub
    refine ⟨?_, rfl⟩
    simp only [IntervalValue.contains, IntervalValue.lower, IntervalValue.upper] at hx hy ⊢
    omega
  · cases hsub

/-- Canonical Triad 1.0 §8 reference check: `T ≤ 70 K` with `65 ± 2` (proved), `69 ± 2` (indeterminate), `74 ± 2` (refuted). -/
theorem temp_reference_examples :
    evalUpperBound { nominal := 65, halfWidth := 2, kind := .gciBound } 70 = .proved ∧
    evalUpperBound { nominal := 69, halfWidth := 2, kind := .gciBound } 70 = .indeterminate ∧
    evalUpperBound { nominal := 74, halfWidth := 2, kind := .gciBound } 70 = .refuted := by
  decide

/-! ### Standalone interval measurement (for SolverRun / general interval requirements) -/

structure IntervalMeasurement where
  metric          : String
  nominal         : Int
  halfWidth       : Int              -- must be ≥ 0 (verified in integrity predicate)
  uncertaintyKind : UncertaintyKind
  provenance      : ProvenanceKind
  deriving Repr, DecidableEq

def IntervalMeasurement.isValid (im : IntervalMeasurement) : Prop :=
  im.halfWidth ≥ 0 ∧ im.provenance.isQualified = true

instance (im : IntervalMeasurement) : Decidable im.isValid := by
  unfold IntervalMeasurement.isValid; infer_instance

def IntervalMeasurement.toInterval (im : IntervalMeasurement) : IntervalValue :=
  { nominal := im.nominal, halfWidth := im.halfWidth.toNat, kind := im.uncertaintyKind }

/-! ### Cross-disciplinary Working Clearance proof (`working_clearance.v1`, Triad 1.0 §7 + Triad 1.1 §1–§2) -/

/-- Part-pair validity invariant (Triad 1.1 §1.3): non-empty, duplicate-free, strictly disjoint part groups. -/
def groupPairValid (ga gb : List String) : Prop :=
  ga ≠ [] ∧ gb ≠ [] ∧ allDistinctList ga ∧ allDistinctList gb ∧ (∀ x ∈ ga, x ∉ gb)

instance (ga gb : List String) : Decidable (groupPairValid ga gb) := by
  unfold groupPairValid; infer_instance

/-- Symmetric part-pair equality (A↔B equals B↔A). -/
def groupPairMatches (ga1 gb1 ga2 gb2 : List String) : Prop :=
  (ga1 = ga2 ∧ gb1 = gb2) ∨ (ga1 = gb2 ∧ gb1 = ga2)

instance (ga1 gb1 ga2 gb2 : List String) : Decidable (groupPairMatches ga1 gb1 ga2 gb2) := by
  unfold groupPairMatches; infer_instance

/-- CAD & tolerance contribution from `MechDfX` (`working_clearance_cad.v1`, exact micrometers). -/
structure WorkingClearanceCad where
  clearanceId   : String
  cadSha256     : String
  reportSha256  : String
  revision      : String := ""
  groupA        : List String := []
  groupB        : List String := []
  gCadMinUm     : Int
  dgMfgUm       : Int
  dgAsmUm       : Int
  provGCad      : ProvenanceKind
  provDgMfg     : ProvenanceKind
  provDgAsm     : ProvenanceKind
  envelopeValid : Bool
  deriving Repr, DecidableEq

/-- FEM deformation & numerical uncertainty contribution from `FEMis` (`working_clearance_fem.v1`, exact micrometers). -/
structure WorkingClearanceFem where
  clearanceId     : String
  cadSha256       : String
  solverSha256    : String
  reportSha256    : String
  revision        : String := ""
  mode            : String
  groupA          : List String := []
  groupB          : List String := []
  analysisKind    : AnalysisKind := .unknown
  sourceNsetA     : String := ""
  sourceNsetB     : String := ""
  sourceMethod    : String := ""
  sourceDirection : String := ""
  liveDgVerified  : Bool := false
  liveDgUm        : Int := 0
  dgThermalUm     : Int
  dgMechUm        : Int
  uNumUm          : Int
  uncertaintyKind : UncertaintyKind
  provDgThermal   : ProvenanceKind
  provDgMech      : ProvenanceKind
  provUNum        : ProvenanceKind
  femQualified    : Bool     -- MUST be true (`QUALIFIED`); `DIAGNOSTIC` is rejected!
  envelopeValid   : Bool
  deriving Repr, DecidableEq

/-- Canonical closure method whitelist (R3-12, 1:1 with FEMis). -/
def isValidClosureMethod (m : String) : Bool :=
  m == "directional" || m == "radial_xy" || m == "radial_xz" || m == "radial_yz" || m == "omnidirectional"

/-- R4-11 + R5-09: Pure visible ASCII non-whitespace token (`0x21 <= c <= 0x7E`, rejects `U+00A0` & control chars).
    Used for literal CalculiX NSET names per §8.2 / §9.3 (allows literal `*` and `?` without wildcard expansion!). -/
def isAsciiVisibleToken (s : String) : Bool :=
  let cs := s.toList
  match cs with
  | [] => false
  | _  => cs.all (fun c => 33 ≤ c.toNat && c.toNat ≤ 126)

/-- CAD part-name token check (`0x21..0x7E`, forbidding `*` and `?` wildcards). -/
def isAsciiTrimmedToken (s : String) : Bool :=
  let cs := s.toList
  match cs with
  | [] => false
  | _  => cs.all (fun c => 33 ≤ c.toNat && c.toNat ≤ 126 && c != '*' && c != '?')

/-- R4-11 + R5-09: Strict ASCII NSET name check (literal §8.2 `0x21..0x7E`, 1:1 with FEMis and ccx). -/
def isValidNsetName (s : String) : Bool :=
  isAsciiVisibleToken s

/-- R4-11: Pure ASCII case-folding (`a`..`z` -> `A`..`Z`) for case-insensitive NSET uniqueness (`vessel_inner` vs `VESSEL_INNER`). -/
def asciiToUpper (s : String) : String :=
  String.ofList (s.toList.map (fun c =>
    if 'a' ≤ c && c ≤ 'z' then Char.ofNat (c.toNat - 32) else c))

/-- Canonical signed Cartesian axis token check (rejects unsigned `"x"` / `"y"` / `"z"`). -/
def isValidAxisDirection (d : String) : Bool :=
  d == "+x" || d == "-x" || d == "+y" || d == "-y" || d == "+z" || d == "-z"

private def splitCharListAux (sep : Char) (cur : List Char) : List Char → List (List Char)
  | []      => [cur.reverse]
  | c :: cs =>
    if c == sep then cur.reverse :: splitCharListAux sep [] cs
    else splitCharListAux sep (c :: cur) cs

private def splitCharList (sep : Char) (cs : List Char) : List (List Char) :=
  splitCharListAux sep [] cs

private def parseDigitsNat : List Char → Option Nat
  | [] => none
  | cs =>
    cs.foldlM (fun acc c =>
      if '0' ≤ c && c ≤ '9' then some (acc * 10 + (c.toNat - '0'.toNat))
      else none) 0

private def pow10Nat : Nat → Nat
  | 0     => 1
  | n + 1 => 10 * pow10Nat n

/-- R4-12 (§8.1): Strict canonical decimal token `^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`
    (rejects leading `+`, scientific notation `6e-1`, leading zeros `01`, and whitespace).
    Uses pure structural list recursion so it reduces cleanly inside Lean 4 `decide` with 0 `ofReduceBool`. -/
private def isValidCanonIntPart : List Char → Bool
  | ['0']      => true
  | c :: rest  => ('1' ≤ c && c ≤ '9') && rest.all (fun ch => '0' ≤ ch && ch ≤ '9')
  | []         => false

def parseDecChars (cs : List Char) : Option (Int × Nat) :=
  let (neg, rest) := match cs with
    | '-' :: r => (true, r)
    | _        => (false, cs)
  if rest.isEmpty then none
  else
    match splitCharList '.' rest with
    | [intPart] =>
      if !isValidCanonIntPart intPart then none
      else
        match parseDigitsNat intPart with
        | some n => some (if neg then -(Int.ofNat n) else Int.ofNat n, 1)
        | none   => none
    | [intPart, fracPart] =>
      if !isValidCanonIntPart intPart || fracPart.isEmpty then none
      else
        match parseDigitsNat intPart, parseDigitsNat fracPart with
        | some ni, some nf =>
          let den := pow10Nat fracPart.length
          let mag := ni * den + nf
          some (if neg then -(Int.ofNat mag) else Int.ofNat mag, den)
        | _, _ => none
    | _ => none

def parseDecTok (tok : String) : Option (Int × Nat) :=
  parseDecChars tok.toList

/-- R4-12 (§8.1): Exact rational check that `"nx,ny,nz"` is a canonical 3D unit vector satisfying
    `(1 - 10^-6)^2 = 999998000001 / 10^12 <= nx^2 + ny^2 + nz^2 <= 1000002000001 / 10^12 = (1 + 10^-6)^2`. -/
def isValidUnitNormalVec (d : String) : Bool :=
  match splitCharList ',' d.toList with
  | [s1, s2, s3] =>
    match parseDecChars s1, parseDecChars s2, parseDecChars s3 with
    | some (n1, d1), some (n2, d2), some (n3, d3) =>
      let bigD : Int := Int.ofNat (d1 * d2 * d3)
      let a : Int := n1 * Int.ofNat (d2 * d3)
      let b : Int := n2 * Int.ofNat (d1 * d3)
      let c : Int := n3 * Int.ofNat (d1 * d2)
      let normSq : Nat := Int.natAbs (a * a + b * b + c * c)
      let dSq : Nat := Int.natAbs (bigD * bigD)
      dSq > 0 &&
        999998000001 * dSq ≤ normSq * 1000000000000 &&
        normSq * 1000000000000 ≤ 1000002000001 * dSq
    | _, _, _ => false
  | _ => false

/-- Strict direction validator (R3-12): either canonical signed axis `±x/±y/±z` or canonical unit normal `"nx,ny,nz"`. -/
def isValidDirection (d : String) : Bool :=
  isValidAxisDirection d || isValidUnitNormalVec d

private def stripTrailingZerosRev : List Char → List Char
  | '0' :: rest => stripTrailingZerosRev rest
  | xs          => xs

/-- R5-11 (§9.4): Normalize trailing fractional zeros and `-0` on a validated §8.1 decimal token
    (e.g. `0.60 -> 0.6`, `-0.00 -> 0`, `-0 -> 0`, `1.000 -> 1`). Pure structural recursion (`0 ofReduceBool`). -/
private def canonDecChars (cs : List Char) : List Char :=
  match parseDecChars cs with
  | none        => []
  | some (0, _) => ['0']
  | some (_, _) =>
    let (neg, rest) := match cs with
      | '-' :: r => (true, r)
      | _        => (false, cs)
    let core :=
      match splitCharList '.' rest with
      | [intPart] => intPart
      | [intPart, fracPart] =>
        match stripTrailingZerosRev fracPart.reverse with
        | []  => intPart
        | rev => intPart ++ ['.'] ++ rev.reverse
      | _ => []
    if neg then '-' :: core else core

private def negateDecChars (cs : List Char) : List Char :=
  let c := canonDecChars cs
  match c with
  | []         => []
  | ['0']      => ['0']
  | '-' :: rst => rst
  | _          => '-' :: c

/-- R5-11 (§9.4): Canonical representation of a validated axis or unit normal (`0.60,0.80,-0.00 -> 0.6,0.8,0`). -/
def canonDirection (d : String) : String :=
  if isValidAxisDirection d then d
  else if isValidUnitNormalVec d then
    match splitCharList ',' d.toList with
    | [s1, s2, s3] =>
      String.ofList (canonDecChars s1 ++ [','] ++ canonDecChars s2 ++ [','] ++ canonDecChars s3)
    | _            => ""
  else ""

/-- Canonical inversion of signed Cartesian axis (`+x <-> -x`) or canonical unit normal (`0.60,0.80,-0.00 <-> -0.6,-0.8,0`, R3-13 + R5-11). -/
def invertDirection (d : String) : String :=
  if d == "+x" then "-x"
  else if d == "-x" then "+x"
  else if d == "+y" then "-y"
  else if d == "-y" then "+y"
  else if d == "+z" then "-z"
  else if d == "-z" then "+z"
  else if isValidUnitNormalVec d then
    match splitCharList ',' d.toList with
    | [s1, s2, s3] =>
      String.ofList (negateDecChars s1 ++ [','] ++ negateDecChars s2 ++ [','] ++ negateDecChars s3)
    | _            => ""
  else ""

/-- Q1 + R3-12 + R3-13 + R5-11: Strictly validate BOTH Charter `(expA, expB, expMethod, expDir)` and FEM
    `(sA, sB, sMethod, sDir)` independently, then compare canonicalized vectors (`0.60,0.80,-0.00 == 0.6,0.8,0`)
    for exact orientation match or simultaneous NSET swap + inverted direction. -/
def clearanceOrientationMatches (sA sB sMethod sDir expA expB expMethod expDir : String) : Bool :=
  if !isValidNsetName sA || !isValidNsetName sB || !isValidNsetName expA || !isValidNsetName expB then
    false
  else if asciiToUpper sA == asciiToUpper sB || asciiToUpper expA == asciiToUpper expB then
    false
  else if !isValidClosureMethod sMethod || !isValidClosureMethod expMethod || sMethod != expMethod then
    false
  else if expMethod == "directional" then
    if !isValidDirection expDir || !isValidDirection sDir then false
    else
      let cExp := canonDirection expDir
      let cSrc := canonDirection sDir
      let inv  := invertDirection expDir
      cExp != "" && cSrc != "" &&
        ((sA == expA && sB == expB && cSrc == cExp) ||
         (sA == expB && sB == expA && inv != "" && cSrc == inv))
  else
    sDir == "" && expDir == "" &&
      ((sA == expA && sB == expB) || (sA == expB && sB == expA))

private def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], ys           => some ys
  | _ :: _, []       => none
  | x :: xs, y :: ys => if x == y then stripPrefixChars xs ys else none

private def extractMiddleChars (pfx sfx cs : List Char) : Option String :=
  match stripPrefixChars pfx cs with
  | none      => none
  | some rest =>
    match stripPrefixChars sfx.reverse rest.reverse with
    | none         => none
    | some midRev  => some (String.ofList midRev.reverse)

private def expandQoiDirShorthand (d : String) : String :=
  if d == "x" then "+x"
  else if d == "y" then "+y"
  else if d == "z" then "+z"
  else d

/-- Q2 + R3-13 + R4-11 + R5-09 + R5-11: Verify that a GCI study's `qoiKey` matches the Charter's clearance closure target
    (supporting `x/+x` shorthand, canonical rational unit normals `0.60,0.80,-0.00 == 0.6,0.8,0`,
    literal §8.2 NSET names incl. `*`/`?`, and simultaneously inverted `(B, A, -dir)`). -/
def gciQoiMatchesClearance (qoiKey expA expB expMethod expDir : String) : Bool :=
  if !isValidNsetName expA || !isValidNsetName expB || asciiToUpper expA == asciiToUpper expB || !isValidClosureMethod expMethod then
    false
  else if expMethod == "directional" then
    if !isValidDirection expDir then false
    else
      let pfx := "clearance_closure_".toList
      let sfxFwd := ("_um:" ++ expA ++ ":" ++ expB).toList
      let sfxInv := ("_um:" ++ expB ++ ":" ++ expA).toList
      let cExp := canonDirection expDir
      let inv := invertDirection expDir
      let fwdOk :=
        match extractMiddleChars pfx sfxFwd qoiKey.toList with
        | some qRaw =>
          let qDir := expandQoiDirShorthand qRaw
          isValidDirection qDir && cExp != "" && canonDirection qDir == cExp
        | none => false
      let invOk :=
        match extractMiddleChars pfx sfxInv qoiKey.toList with
        | some qRaw =>
          let qDir := expandQoiDirShorthand qRaw
          isValidDirection qDir && inv != "" && canonDirection qDir == inv
        | none => false
      fwdOk || invOk
  else
    expDir == "" &&
      (qoiKey == "clearance_closure_" ++ expMethod ++ "_um:" ++ expA ++ ":" ++ expB ||
       qoiKey == "clearance_closure_" ++ expMethod ++ "_um:" ++ expB ++ ":" ++ expA)

/-- Combined cross-disciplinary working clearance evidence bound to one STEP revision. -/
structure WorkingClearanceRecord where
  clearanceId : String
  cad         : WorkingClearanceCad
  fem         : WorkingClearanceFem
  deriving Repr, DecidableEq

def WorkingClearanceRecord.nominalUm (wc : WorkingClearanceRecord) : Int :=
  wc.cad.gCadMinUm - wc.cad.dgMfgUm - wc.cad.dgAsmUm - wc.fem.dgThermalUm - wc.fem.dgMechUm

def WorkingClearanceRecord.minUm (wc : WorkingClearanceRecord) : Int :=
  wc.nominalUm - wc.fem.uNumUm

def WorkingClearanceRecord.maxUm (wc : WorkingClearanceRecord) : Int :=
  wc.nominalUm + wc.fem.uNumUm

def WorkingClearanceRecord.toInterval (wc : WorkingClearanceRecord) : IntervalValue :=
  { nominal := wc.nominalUm, halfWidth := wc.fem.uNumUm.toNat, kind := wc.fem.uncertaintyKind }

def evalWorkingClearance (wc : WorkingClearanceRecord) (gReqUm : Int) : IntervalVerdict :=
  if wc.minUm ≥ gReqUm then .proved
  else if wc.maxUm < gReqUm then .refuted
  else .indeterminate

/-- Integrity predicate for a `working_clearance.v1` record (Triad 1.1 §1–§2):
    - Matching clearance IDs and live STEP SHA-256 across CAD and FEM
    - Valid 64-hex digests on reports and solver evidence
    - Verified `triad_envelope.v1` on both CAD and FEM + `QUALIFIED` FEM status
    - Valid non-empty disjoint part pairs (`groupA`, `groupB`) matching symmetrically between CAD and FEM
    - Admissible physics analysis kind (`.thermoMechanical`, or `.static` ONLY when `dgThermalUm = 0`;
      `.modal`, `.buckling`, `.thermal`, and `.unknown` are strictly rejected!)
    - Non-negative penalties & numerical uncertainty (prevents negative-penalty gaming!)
    - ZERO `agent_assumption` provenance across all 6 physical parameters! -/
def WorkingClearanceIntegrity (liveCadHash : String) (wc : WorkingClearanceRecord) : Prop :=
  wc.cad.clearanceId = wc.clearanceId ∧
  wc.fem.clearanceId = wc.clearanceId ∧
  isValidSha256Hex liveCadHash = true ∧
  wc.cad.cadSha256 = liveCadHash ∧
  wc.fem.cadSha256 = liveCadHash ∧
  isValidSha256Hex wc.cad.reportSha256 = true ∧
  isValidSha256Hex wc.fem.reportSha256 = true ∧
  isValidSha256Hex wc.fem.solverSha256 = true ∧
  wc.cad.envelopeValid = true ∧
  wc.fem.envelopeValid = true ∧
  wc.fem.femQualified = true ∧
  (wc.cad.revision ≠ "" → wc.fem.revision ≠ "" → wc.cad.revision = wc.fem.revision) ∧
  groupPairValid wc.cad.groupA wc.cad.groupB ∧
  groupPairValid wc.fem.groupA wc.fem.groupB ∧
  groupPairMatches wc.cad.groupA wc.cad.groupB wc.fem.groupA wc.fem.groupB ∧
  (wc.fem.analysisKind = .thermoMechanical ∨ (wc.fem.dgThermalUm = 0 ∧ wc.fem.analysisKind = .static)) ∧
  wc.cad.dgMfgUm ≥ 0 ∧
  wc.cad.dgAsmUm ≥ 0 ∧
  (wc.fem.sourceNsetA = "" ∨ (isValidNsetName wc.fem.sourceNsetA = true ∧ isValidNsetName wc.fem.sourceNsetB = true ∧ asciiToUpper wc.fem.sourceNsetA ≠ asciiToUpper wc.fem.sourceNsetB)) ∧
  wc.fem.liveDgVerified = true ∧
  wc.fem.liveDgUm ≥ 0 ∧
  wc.fem.dgThermalUm ≥ 0 ∧
  wc.fem.dgMechUm ≥ 0 ∧
  wc.fem.dgThermalUm + wc.fem.dgMechUm ≥ wc.fem.liveDgUm ∧
  wc.fem.uNumUm ≥ 0 ∧
  (wc.fem.uncertaintyKind = .gciBound → wc.fem.uNumUm > 0) ∧
  wc.cad.provGCad.isQualified = true ∧
  wc.cad.provDgMfg.isQualified = true ∧
  wc.cad.provDgAsm.isQualified = true ∧
  wc.fem.provDgThermal.isQualified = true ∧
  wc.fem.provDgMech.isQualified = true ∧
  wc.fem.provUNum.isQualified = true

instance (h : String) (wc : WorkingClearanceRecord) : Decidable (WorkingClearanceIntegrity h wc) := by
  unfold WorkingClearanceIntegrity; infer_instance

/-- Soundness predicate for a Charter working-clearance requirement (`PROVED`).
    Enforces part-pair binding to `expectedGroupA` / `expectedGroupB` and that ALL allowed
    uncertainty kinds are deterministic bounds (`isDeterministicBound = true`). -/
def WorkingClearanceSound (liveCadHash : String) (wc : WorkingClearanceRecord)
    (mode : String) (expectedGroupA expectedGroupB : List String)
    (gReqUm : Int) (allowedKinds : List UncertaintyKind) : Prop :=
  WorkingClearanceIntegrity liveCadHash wc ∧
  wc.fem.mode = mode ∧
  groupPairValid expectedGroupA expectedGroupB ∧
  groupPairMatches wc.cad.groupA wc.cad.groupB expectedGroupA expectedGroupB ∧
  groupPairMatches wc.fem.groupA wc.fem.groupB expectedGroupA expectedGroupB ∧
  allowedKinds ≠ [] ∧
  (∀ k ∈ allowedKinds, k.isDeterministicBound = true) ∧
  wc.fem.uncertaintyKind ∈ allowedKinds ∧
  evalWorkingClearance wc gReqUm = .proved

instance (h : String) (wc : WorkingClearanceRecord) (m : String) (ea eb : List String)
    (g : Int) (ks : List UncertaintyKind) :
    Decidable (WorkingClearanceSound h wc m ea eb g ks) := by
  unfold WorkingClearanceSound; infer_instance

/-- Indeterminacy predicate: all provenance/hash/part-pair/analysis-kind/mode/deterministic-uncertainty-kind
    checks pass, but `u_num_um` straddles `g_req_um` (`g_work_min < g_req ≤ g_work_max`). -/
def WorkingClearanceIndeterminate (liveCadHash : String) (wc : WorkingClearanceRecord)
    (mode : String) (expectedGroupA expectedGroupB : List String)
    (gReqUm : Int) (allowedKinds : List UncertaintyKind) : Prop :=
  WorkingClearanceIntegrity liveCadHash wc ∧
  wc.fem.mode = mode ∧
  groupPairValid expectedGroupA expectedGroupB ∧
  groupPairMatches wc.cad.groupA wc.cad.groupB expectedGroupA expectedGroupB ∧
  groupPairMatches wc.fem.groupA wc.fem.groupB expectedGroupA expectedGroupB ∧
  allowedKinds ≠ [] ∧
  (∀ k ∈ allowedKinds, k.isDeterministicBound = true) ∧
  wc.fem.uncertaintyKind ∈ allowedKinds ∧
  evalWorkingClearance wc gReqUm = .indeterminate

instance (h : String) (wc : WorkingClearanceRecord) (m : String) (ea eb : List String)
    (g : Int) (ks : List UncertaintyKind) :
    Decidable (WorkingClearanceIndeterminate h wc m ea eb g ks) := by
  unfold WorkingClearanceIndeterminate; infer_instance

/-! ### Universal cross-disciplinary Working Clearance theorems -/

/-- Universal theorem: a `WorkingClearanceSound` proof guarantees:
    1. CAD and FEM are cryptographically locked to the identical live STEP revision,
    2. CAD and FEM part pairs are valid, disjoint, and match the Charter's `(expectedGroupA, expectedGroupB)`,
    3. `analysisKind` is admissible (`.thermoMechanical`, or `.static` with `dgThermalUm = 0`),
    4. ZERO physical inputs originate from unconfirmed `agent_assumption`,
    5. `uncertaintyKind` is explicitly authorized by the frozen Charter AND deterministic, and
    6. EVERY true clearance `g_true ∈ [g_work_min, g_work_max]` satisfies `g_true ≥ gReqUm`. -/
theorem working_clearance_proved_sound (liveCadHash : String) (wc : WorkingClearanceRecord)
    (mode : String) (expectedGroupA expectedGroupB : List String)
    (gReqUm : Int) (allowedKinds : List UncertaintyKind)
    (h : WorkingClearanceSound liveCadHash wc mode expectedGroupA expectedGroupB gReqUm allowedKinds) :
    wc.cad.cadSha256 = wc.fem.cadSha256 ∧
    wc.cad.cadSha256 = liveCadHash ∧
    groupPairMatches wc.cad.groupA wc.cad.groupB expectedGroupA expectedGroupB ∧
    groupPairMatches wc.fem.groupA wc.fem.groupB expectedGroupA expectedGroupB ∧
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
  rcases h with ⟨hInt, _, _, hPairCad, hPairFem, _, hAllDet, hKind, hEval⟩
  rcases hInt with ⟨_, _, _, hCadSha, hFemSha, _, _, _, _, _, _, _, _, _, _, hAk, _, _, _, _, _, _, _, _, _, _, hP1, hP2, hP3, hP4, hP5, hP6⟩
  have hNe : ∀ p : ProvenanceKind, p.isQualified = true → p ≠ .agentAssumption := by
    intro p hp heq; subst heq; cases hp
  refine ⟨hCadSha.trans hFemSha.symm, hCadSha, hPairCad, hPairFem, hAk,
    hNe _ hP1, hNe _ hP2, hNe _ hP3, hNe _ hP4, hNe _ hP5, hNe _ hP6, hKind, hAllDet _ hKind, ?_⟩
  intro gTrue ⟨hLo, _⟩
  unfold evalWorkingClearance at hEval
  split at hEval
  · omega
  · split at hEval <;> cases hEval

/-- Universal theorem: when `evalWorkingClearance wc gReqUm = .refuted` under valid integrity
    (`u_num_um ≥ 0`), the uncertainty interval is non-empty (`minUm ≤ maxUm`) AND EVERY true
    clearance `g_true ∈ [g_work_min, g_work_max]` violates `g_true ≥ gReqUm`. -/
theorem working_clearance_refuted_sound (liveCadHash : String) (wc : WorkingClearanceRecord)
    (gReqUm : Int)
    (hInt : WorkingClearanceIntegrity liveCadHash wc)
    (hRef : evalWorkingClearance wc gReqUm = .refuted) :
    wc.minUm ≤ wc.maxUm ∧
    (∀ gTrue : Int, wc.minUm ≤ gTrue ∧ gTrue ≤ wc.maxUm → ¬ (gTrue ≥ gReqUm)) := by
  rcases hInt with ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, hUNonNeg, _, _, _, _, _, _, _⟩
  refine ⟨?_, ?_⟩
  · unfold WorkingClearanceRecord.minUm WorkingClearanceRecord.maxUm; omega
  · intro gTrue ⟨_, hHi⟩
    unfold evalWorkingClearance at hRef
    split at hRef
    · cases hRef
    · split at hRef
      · omega
      · cases hRef

/-- Universal conservative monotonicity theorem: increasing any penalty or numerical uncertainty
    can NEVER increase the guaranteed minimum working clearance `g_work_min_um`. -/
theorem working_clearance_monotonic_in_penalties (wc1 wc2 : WorkingClearanceRecord)
    (hCad : wc2.cad.gCadMinUm ≤ wc1.cad.gCadMinUm)
    (hMfg : wc1.cad.dgMfgUm ≤ wc2.cad.dgMfgUm)
    (hAsm : wc1.cad.dgAsmUm ≤ wc2.cad.dgAsmUm)
    (hTh  : wc1.fem.dgThermalUm ≤ wc2.fem.dgThermalUm)
    (hMc  : wc1.fem.dgMechUm ≤ wc2.fem.dgMechUm)
    (hU   : wc1.fem.uNumUm ≤ wc2.fem.uNumUm) :
    wc2.minUm ≤ wc1.minUm := by
  unfold WorkingClearanceRecord.minUm WorkingClearanceRecord.nominalUm
  omega

end EngCert.Core
