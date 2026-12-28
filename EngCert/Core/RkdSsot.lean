/-
  EngCert.Core.RkdSsot — Certified O(n * L) RKD / ESKD documentation verifier in Lean 4 (v4.1).

  Hardened against v4.0.1 Red-Team findings:
    1. Strict 64-hex SHA-256 digest validation (`isValidSha256Hex`) — permanently blocks
       sentinel-string collisions like `"FILE_MISSING" == "FILE_MISSING"`.
    2. True O(n * L) uniqueness & membership via a certified character-prefix `StrTrie`
       (replaces quadratic `hasNoDupStrings` and `O(D * B)` list scans so 500+ row BOMs
       verify cleanly without hitting `whnf` heartbeat timeouts, zero `ofReduceBool`).
    3. Universal meta-theorems lifted from `rkdCheckBool = true`:
       - `rkd_cad_bom_qty_parity`
       - `rkd_no_ghost_callout`
       - `rkd_schematic_designators_closed`
       - `rkd_all_source_digests_verified` (includes `isValidSha256Hex = true`)
-/
import EngCert.Core.Physics

namespace EngCert.Core

/-! ### Certified O(n * L) character trie for duplicate-free & membership checks -/

inductive StrTrie where
  | node (isEnd : Bool) (children : List (Char × StrTrie))
  deriving Repr

namespace StrTrie

def empty : StrTrie := .node false []

private def lookupChild : List (Char × StrTrie) → Char → Option StrTrie
  | [], _ => none
  | (c, t) :: rest, target => if c == target then some t else lookupChild rest target

private def updateChild : List (Char × StrTrie) → Char → StrTrie → List (Char × StrTrie)
  | [], target, t => [(target, t)]
  | (c, old) :: rest, target, t =>
      if c == target then (c, t) :: rest else (c, old) :: updateChild rest target t

def containsChars : StrTrie → List Char → Bool
  | .node isEnd _, [] => isEnd
  | .node _ ch, c :: cs =>
      match lookupChild ch c with
      | none   => false
      | some t => containsChars t cs

def insertChars : StrTrie → List Char → StrTrie
  | .node _ ch, [] => .node true ch
  | .node isEnd ch, c :: cs =>
      let sub := match lookupChild ch c with
        | none   => empty
        | some t => t
      .node isEnd (updateChild ch c (insertChars sub cs))

def insertUniqueChars : StrTrie → List Char → Option StrTrie
  | .node isEnd ch, [] =>
      if isEnd then none else some (.node true ch)
  | .node isEnd ch, c :: cs =>
      let sub := match lookupChild ch c with
        | none   => empty
        | some t => t
      match insertUniqueChars sub cs with
      | none     => none
      | some sub' => some (.node isEnd (updateChild ch c sub'))

def contains (t : StrTrie) (s : String) : Bool :=
  containsChars t s.toList

def insert (t : StrTrie) (s : String) : StrTrie :=
  insertChars t s.toList

def ofList (xs : List String) : StrTrie :=
  xs.foldl insert empty

def allUniqueAux : StrTrie → List String → Bool
  | _, [] => true
  | t, x :: xs =>
      match insertUniqueChars t x.toList with
      | none    => false
      | some t' => allUniqueAux t' xs

def allUnique (xs : List String) : Bool :=
  allUniqueAux empty xs

/-! ### Soundness lemmas for `StrTrie` membership (used by `rkd_schematic_designators_closed`) -/

private theorem lookupChild_updateChild_eq (ch : List (Char × StrTrie)) (c : Char) (t : StrTrie) :
    lookupChild (updateChild ch c t) c = some t := by
  induction ch with
  | nil => simp [updateChild, lookupChild]
  | cons p rest ih =>
    rcases p with ⟨c', old⟩
    unfold updateChild
    by_cases h : c' = c
    · subst h; simp [lookupChild]
    · have hne : (c' == c) = false := beq_false_of_ne h
      simp [hne, lookupChild, ih]

private theorem lookupChild_updateChild_ne (ch : List (Char × StrTrie)) (c target : Char) (t : StrTrie)
    (hne : c ≠ target) :
    lookupChild (updateChild ch c t) target = lookupChild ch target := by
  induction ch with
  | nil =>
    have hne' : (c == target) = false := beq_false_of_ne hne
    simp [updateChild, lookupChild, hne']
  | cons p rest ih =>
    rcases p with ⟨c', old⟩
    unfold updateChild
    by_cases h1 : c' = c
    · subst h1
      have hne' : (c' == target) = false := beq_false_of_ne hne
      simp [lookupChild, hne']
    · have h1' : (c' == c) = false := beq_false_of_ne h1
      simp only [h1', Bool.false_eq_true, ↓reduceIte, lookupChild]
      by_cases h2 : c' = target
      · subst h2; simp
      · have h2' : (c' == target) = false := beq_false_of_ne h2
        simp [h2', ih]

private theorem containsChars_empty : ∀ cs : List Char, containsChars empty cs = false
  | [] => rfl
  | _ :: _ => rfl

private theorem containsChars_insertChars_imp :
    ∀ (cs : List Char) (t : StrTrie) (target : List Char),
      containsChars (insertChars t cs) target = true →
      target = cs ∨ containsChars t target = true := by
  intro cs
  induction cs with
  | nil =>
    intro t target h
    cases t with
    | node isEnd ch =>
      cases target with
      | nil => exact Or.inl rfl
      | cons c rest => exact Or.inr h
  | cons c cs ih =>
    intro t target h
    cases t with
    | node isEnd ch =>
      cases target with
      | nil => exact Or.inr h
      | cons tc trest =>
        simp only [insertChars, containsChars] at h
        by_cases hceq : c = tc
        · subst hceq
          rw [lookupChild_updateChild_eq] at h
          cases hlu : lookupChild ch c with
          | none =>
            rw [hlu] at h
            rcases ih empty trest h with heq | hmem
            · exact Or.inl (congrArg (c :: ·) heq)
            · rw [containsChars_empty] at hmem; cases hmem
          | some sub =>
            rw [hlu] at h
            rcases ih sub trest h with heq | hmem
            · exact Or.inl (congrArg (c :: ·) heq)
            · exact Or.inr (by simp [containsChars, hlu, hmem])
        · rw [lookupChild_updateChild_ne ch c tc _ hceq] at h
          exact Or.inr (by simp [containsChars]; exact h)

private theorem contains_insert_imp (t : StrTrie) (x target : String)
    (h : contains (insert t x) target = true) :
    target = x ∨ contains t target = true := by
  unfold contains insert at h
  unfold contains
  rcases containsChars_insertChars_imp x.toList t target.toList h with hlist | hold
  · exact Or.inl (String.ext hlist)
  · exact Or.inr hold

private theorem contains_foldl_imp (xs : List String) :
    ∀ (t : StrTrie) (target : String),
      contains (xs.foldl insert t) target = true →
      target ∈ xs ∨ contains t target = true := by
  induction xs with
  | nil => intro t target h; exact Or.inr h
  | cons x rest ih =>
    intro t target h
    simp only [List.foldl] at h
    rcases ih (insert t x) target h with hmem | hprev
    · exact Or.inl (List.Mem.tail x hmem)
    · rcases contains_insert_imp t x target hprev with heq | hold
      · subst heq; exact Or.inl (List.Mem.head rest)
      · exact Or.inr hold

theorem contains_ofList_mem (xs : List String) (target : String)
    (h : contains (ofList xs) target = true) : target ∈ xs := by
  rcases contains_foldl_imp xs empty target h with hmem | hemp
  · exact hmem
  · unfold contains at hemp; rw [containsChars_empty] at hemp; cases hemp

end StrTrie

/-! ### RKD / ESKD data model -/

inductive CadModelingStatus where
  | modeled
  | consumable
  | reference
  deriving Repr, DecidableEq

/-- Canonical BOM quantity representation (Triad 1.0 §4.2):
    - `discrete`: exact integer count (mandatory `>= 1` for `modeled` CAD parts)
    - `continuousMilli`: fractional quantity scaled by 1000 (`consumable` / `reference` ONLY)
    - `asRequired`: `"AR"` (`consumable` / `reference` ONLY; requires non-empty `uom` or `notes`) -/
inductive QtyKind where
  | discrete
  | continuousMilli
  | asRequired
  deriving Repr, DecidableEq

structure CadPartRow where
  partNumber : String
  qty        : Nat
  massEachMg : Nat     -- milligrams (1 g = 1000 mg, 1 kg = 1_000_000 mg)
  material   : String
  deriving Repr, DecidableEq

structure BomRow where
  partNumber      : String
  balloon         : String
  qty             : Nat
  qtyKind         : QtyKind := .discrete
  arJustification : String := ""
  massEachMg      : Nat
  material        : String
  cadStatus       : CadModelingStatus
  deriving Repr, DecidableEq

structure CalloutRow where
  balloon    : String
  partNumber : String
  qty        : Nat
  qtyKind    : QtyKind := .discrete
  material   : String
  deriving Repr, DecidableEq

structure DesignatorRow where
  designator : String
  partNumber : String
  deriving Repr, DecidableEq

structure SourceDigestRow where
  artifactKey    : String
  expectedSha256 : String
  actualSha256   : String
  deriving Repr, DecidableEq

/-- Frozen RKD acceptance criteria in Charter. -/
structure RkdCharter where
  massRollupTolPermille   : Nat
  requireMaterialOnDraws  : Bool
  requireE4Schematic      : Bool
  requireStandardsChecked : Bool         -- P1-1 fix: when true, allowedStandards & citedStandards must BOTH be non-empty!
  allowedStandards        : List String  -- non-empty => every cited standard must appear here
  deriving Repr, DecidableEq

structure RkdEvidence where
  packageId           : String
  packageSha256       : String
  embeddedCadStepSha  : String          -- extracted from `source_artifacts.cad_step.sha256` inside the RKD file
  revision            : String := ""    -- R1: technical revision from `document_header.revision`
  declaredTotalMassMg : Nat
  sourceDigests       : List SourceDigestRow
  cadParts            : List CadPartRow
  bomItems            : List BomRow
  drawingCallouts     : List CalloutRow
  schematicDesigs     : List DesignatorRow
  bomDesigs           : List DesignatorRow
  citedStandards      : List String
  missingMassItems    : List String := []  -- Triad 1.2 §3: items with `mass_each_kg: null` or `declared_total_mass_kg: null`
  deriving Repr, DecidableEq

/-! ### Exact integer mass rollups (micro-grams = 0.001 mg, zero per-row truncation!) & QtyKind validity -/

def bomRowMassMicroG (r : BomRow) : Nat :=
  match r.qtyKind with
  | .discrete        => r.qty * r.massEachMg * 1000
  | .continuousMilli => r.qty * r.massEachMg
  | .asRequired      => r.massEachMg * 1000

/-- E7: Exact Unicode whitespace check matching Python `str.isspace()` + BOM (`U+FEFF`). -/
def isUnicodeWhitespace (c : Char) : Bool :=
  let n := c.toNat
  n == 0x0009 || n == 0x000A || n == 0x000B || n == 0x000C || n == 0x000D ||
  n == 0x001C || n == 0x001D || n == 0x001E || n == 0x001F ||
  n == 0x0020 || n == 0x0085 || n == 0x00A0 || n == 0x1680 ||
  (0x2000 ≤ n && n ≤ 0x200A) ||
  n == 0x2028 || n == 0x2029 || n == 0x202F || n == 0x205F || n == 0x3000 || n == 0xFEFF

def hasNonBlankChar (s : String) : Bool :=
  s.toList.any (fun c => !isUnicodeWhitespace c)

def bomRowQtyValid (r : BomRow) : Bool :=
  match r.cadStatus, r.qtyKind with
  | .modeled, .discrete        => decide (r.qty ≥ 1)
  | .modeled, _                => false
  | _,        .discrete        => decide (r.qty ≥ 1)
  | _,        .continuousMilli => decide (r.qty > 0)
  | _,        .asRequired      => (r.qty == 0) && (hasNonBlankChar r.arJustification || decide (r.massEachMg > 0))

def cadTotalMassMg (rows : List CadPartRow) : Nat :=
  rows.foldl (fun acc r => acc + r.qty * r.massEachMg) 0

def bomTotalMassMicroG (rows : List BomRow) : Nat :=
  rows.foldl (fun acc r => acc + bomRowMassMicroG r) 0

def bomModeledMassMicroG (rows : List BomRow) : Nat :=
  rows.foldl (fun acc r => if r.cadStatus == .modeled then acc + bomRowMassMicroG r else acc) 0

/-! ### O(n * L) certified boolean checkers -/

def isStrictlySorted : List String → Bool
  | []             => true
  | [_]            => true
  | a :: b :: rest => decide (a < b) && isStrictlySorted (b :: rest)

def cadBomAligned : List CadPartRow → List BomRow → Bool
  | [], [] => true
  | c :: cs, b :: bs =>
      (c.partNumber == b.partNumber) &&
      (b.cadStatus == .modeled) &&
      (b.qtyKind == .discrete) &&
      decide (b.qty ≥ 1) &&
      (c.qty == b.qty) &&
      (c.massEachMg == b.massEachMg) &&
      (c.material == b.material) &&
      cadBomAligned cs bs
  | _, _ => false

def bomCalloutsAligned (reqMat : Bool) : List BomRow → List CalloutRow → Bool
  | [], [] => true
  | b :: bs, c :: cs =>
      (b.balloon == c.balloon) &&
      (b.partNumber == c.partNumber) &&
      (b.qty == c.qty) &&
      (b.qtyKind == c.qtyKind) &&
      -- P0-F fix: when requireMaterialOnDraws=true, FORBID empty-string "" == "" materials!
      (!reqMat || (b.material != "" && b.material == c.material)) &&
      bomCalloutsAligned reqMat bs cs
  | _, _ => false

def desigsAligned : List DesignatorRow → List DesignatorRow → Bool
  | [], [] => true
  | s :: ss, b :: bs =>
      (s.designator == b.designator) &&
      (s.partNumber == b.partNumber) &&
      desigsAligned ss bs
  | _, _ => false

/-- O((B + D) * L) trie-accelerated check: every designator's partNumber exists in `bomPns`. -/
def allDesigsInBom (bomPns : List String) (ds : List DesignatorRow) : Bool :=
  if ds.isEmpty then true
  else
    let trie := StrTrie.ofList bomPns
    ds.all (fun d => trie.contains d.partNumber)

def standardsAllowed (reqChecked : Bool) (allowed cited : List String) : Bool :=
  if reqChecked then
    if allowed.isEmpty || cited.isEmpty then false
    else
      let trie := StrTrie.ofList allowed
      cited.all (fun st => trie.contains st)
  else if allowed.isEmpty || cited.isEmpty then true
  else
    let trie := StrTrie.ofList allowed
    cited.all (fun st => trie.contains st)

/-- Strict digest check: both expected and actual MUST be valid 64-hex SHA-256 strings and equal! -/
def sourceDigestOk (s : SourceDigestRow) : Bool :=
  isValidSha256Hex s.expectedSha256 && (s.expectedSha256 == s.actualSha256)

def relWithinBool (measured target : Nat) (tolPermille : Nat) : Bool :=
  let diff := if measured ≥ target then measured - target else target - measured
  decide (diff * 1000 ≤ tolPermille * target)

/-- Complete O(n * L) RKD verification boolean kernel function. -/
def rkdCheckBool (rc : RkdCharter) (cadStepHash : String) (pkg : RkdEvidence) : Bool :=
  let modeledBom := pkg.bomItems.filter (fun b => b.cadStatus == .modeled)
  let bomPns := pkg.bomItems.map (·.partNumber)
  let bomBalloons := pkg.bomItems.map (·.balloon)
  let schDesigs := pkg.schematicDesigs.map (·.designator)
  isValidSha256Hex pkg.packageSha256 &&
  isValidSha256Hex pkg.embeddedCadStepSha &&
  (pkg.embeddedCadStepSha == cadStepHash) &&
  (!pkg.sourceDigests.isEmpty) &&
  pkg.sourceDigests.all sourceDigestOk &&
  (!pkg.bomItems.isEmpty) &&
  pkg.bomItems.all bomRowQtyValid &&
  isStrictlySorted bomPns &&
  StrTrie.allUnique bomBalloons &&
  cadBomAligned pkg.cadParts modeledBom &&
  bomCalloutsAligned rc.requireMaterialOnDraws pkg.bomItems pkg.drawingCallouts &&
  (!rc.requireE4Schematic || !pkg.schematicDesigs.isEmpty) &&
  isStrictlySorted schDesigs &&
  desigsAligned pkg.schematicDesigs pkg.bomDesigs &&
  allDesigsInBom bomPns pkg.schematicDesigs &&
  relWithinBool (bomTotalMassMicroG pkg.bomItems) (pkg.declaredTotalMassMg * 1000) rc.massRollupTolPermille &&
  relWithinBool (bomModeledMassMicroG pkg.bomItems) (cadTotalMassMg pkg.cadParts * 1000) rc.massRollupTolPermille &&
  standardsAllowed rc.requireStandardsChecked rc.allowedStandards pkg.citedStandards &&
  pkg.missingMassItems.isEmpty

def RkdPackageSound (rc : RkdCharter) (cadStepHash : String) (pkg : RkdEvidence) : Prop :=
  rkdCheckBool rc cadStepHash pkg = true

instance (rc : RkdCharter) (h : String) (pkg : RkdEvidence) : Decidable (RkdPackageSound rc h pkg) := by
  unfold RkdPackageSound; infer_instance

/-! ### Human-readable RKD diagnostics -/

def diagnoseRkd (rc : RkdCharter) (cadStepHash : String) (pkg : RkdEvidence) : List String :=
  let modeledBom := pkg.bomItems.filter (fun b => b.cadStatus == .modeled)
  let bomPns := pkg.bomItems.map (·.partNumber)
  let bomBalloons := pkg.bomItems.map (·.balloon)
  let schDesigs := pkg.schematicDesigs.map (·.designator)
  let e1 := if isValidSha256Hex pkg.packageSha256 then [] else [s!"[RKD/{pkg.packageId}] Invalid or missing packageSha256"]
  let e2 := if isValidSha256Hex pkg.embeddedCadStepSha && pkg.embeddedCadStepSha == cadStepHash then []
    else [s!"[RKD/{pkg.packageId}] embeddedCadStepSha invalid or mismatch with live STEP"]
  let e3 := if !pkg.sourceDigests.isEmpty then [] else [s!"[RKD/{pkg.packageId}] No source artifact digests provided"]
  let e4 := pkg.sourceDigests.filterMap fun s =>
    if sourceDigestOk s then none else some s!"[RKD/{pkg.packageId}] Source digest invalid/mismatch: {s.artifactKey}"
  let e5 := if !pkg.bomItems.isEmpty then [] else [s!"[RKD/{pkg.packageId}] Empty BOM table"]
  let e6 := if isStrictlySorted bomPns then [] else [s!"[RKD/{pkg.packageId}] BOM part numbers not strictly sorted / contain duplicates"]
  let e7 := if StrTrie.allUnique bomBalloons then [] else [s!"[RKD/{pkg.packageId}] Duplicate balloon numbers in BOM"]
  let e8 := if cadBomAligned pkg.cadParts modeledBom then [] else [s!"[RKD/{pkg.packageId}] CAD <-> Modeled BOM mismatch (count/qty/mass/material)"]
  let e9 := if bomCalloutsAligned rc.requireMaterialOnDraws pkg.bomItems pkg.drawingCallouts then [] else [s!"[RKD/{pkg.packageId}] BOM <-> Drawing callouts mismatch"]
  let e10 := if !rc.requireE4Schematic || !pkg.schematicDesigs.isEmpty then [] else [s!"[RKD/{pkg.packageId}] Required E3/E4 schematic designators missing"]
  let e11 := if isStrictlySorted schDesigs then [] else [s!"[RKD/{pkg.packageId}] Schematic designators not strictly sorted / contain duplicates"]
  let e12 := if desigsAligned pkg.schematicDesigs pkg.bomDesigs then [] else [s!"[RKD/{pkg.packageId}] Schematic <-> BOM designators mismatch"]
  let e13 := if allDesigsInBom bomPns pkg.schematicDesigs then [] else [s!"[RKD/{pkg.packageId}] Schematic designator references part absent from BOM"]
  let e14 :=
    if !pkg.missingMassItems.isEmpty then
      -- P1 #2 / Addendum 1.2.1 §A3: When mass items are unknown, do NOT report a deceptive exact
      -- `0ug != declared` mismatch; only flag a proved one-sided lower-bound breach if declared mass is known!
      if pkg.missingMassItems.contains "declared_total_mass_kg" then []
      else
        let partialUg := bomTotalMassMicroG pkg.bomItems
        let declUg := pkg.declaredTotalMassMg * 1000
        if partialUg > declUg && !relWithinBool partialUg declUg rc.massRollupTolPermille then
          [s!"[RKD/{pkg.packageId}] Known partial BOM mass lower bound {partialUg}ug already exceeds declared {declUg}ug (> {rc.massRollupTolPermille}‰)"]
        else []
    else if relWithinBool (bomTotalMassMicroG pkg.bomItems) (pkg.declaredTotalMassMg * 1000) rc.massRollupTolPermille then []
    else [s!"[RKD/{pkg.packageId}] BOM total mass {bomTotalMassMicroG pkg.bomItems}ug vs declared {pkg.declaredTotalMassMg * 1000}ug exceeds {rc.massRollupTolPermille}‰"]
  let e15 :=
    if !pkg.missingMassItems.isEmpty then []
    else if relWithinBool (bomModeledMassMicroG pkg.bomItems) (cadTotalMassMg pkg.cadParts * 1000) rc.massRollupTolPermille then []
    else [s!"[RKD/{pkg.packageId}] Modeled BOM mass {bomModeledMassMicroG pkg.bomItems}ug vs CAD mass {cadTotalMassMg pkg.cadParts * 1000}ug exceeds {rc.massRollupTolPermille}‰"]
  let e16 := if standardsAllowed rc.requireStandardsChecked rc.allowedStandards pkg.citedStandards then []
    else [s!"[RKD/{pkg.packageId}] Standards check failed (missing whitelist/citations or standard outside Charter.allowedStandards)"]
  let e17 := pkg.bomItems.filterMap fun b =>
    if bomRowQtyValid b then none
    else some s!"[RKD/{pkg.packageId}] Invalid qty/qtyKind for part '{b.partNumber}' (status={repr b.cadStatus}, qtyKind={repr b.qtyKind}, qty={b.qty}, arJustification='{b.arJustification}')"
  let e18 := if pkg.missingMassItems.isEmpty then []
    else [s!"[RKD/MISSING_PART_MASS] {pkg.packageId}: missing mass_each_kg/declared_total_mass_kg for {pkg.missingMassItems} (known_partial_bom_mass_ug={bomTotalMassMicroG pkg.bomItems}; full mass rollup incomplete)"]
  e1 ++ e2 ++ e3 ++ e4 ++ e5 ++ e6 ++ e7 ++ e8 ++ e9 ++ e10 ++ e11 ++ e12 ++ e13 ++ e14 ++ e15 ++ e16 ++ e17 ++ e18

/-! ### Universal RKD meta-theorems (proved once for ALL possible RKD packages) -/

private theorem cadBomAligned_mem_left :
    ∀ (cs : List CadPartRow) (bs : List BomRow),
      cadBomAligned cs bs = true →
      ∀ c ∈ cs, ∃ b ∈ bs, b.partNumber = c.partNumber ∧ b.cadStatus = .modeled ∧ b.qtyKind = .discrete ∧ b.qty ≥ 1 ∧ b.qty = c.qty ∧ b.massEachMg = c.massEachMg := by
  intro cs
  induction cs with
  | nil => intro _ _ _ hc; cases hc
  | cons c cs ih =>
    intro bs h
    cases bs with
    | nil => simp [cadBomAligned] at h
    | cons b bs =>
      simp only [cadBomAligned, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
      rcases h with ⟨⟨⟨⟨⟨⟨⟨hpn, hst⟩, hqk⟩, hge1⟩, hqty⟩, hmass⟩, _⟩, htail⟩
      intro x hx
      cases hx with
      | head => exact ⟨b, List.Mem.head bs, hpn.symm, hst, hqk, hge1, hqty.symm, hmass.symm⟩
      | tail _ hmem =>
        have ⟨b', hb', rest⟩ := ih bs htail x hmem
        exact ⟨b', List.Mem.tail b hb', rest⟩

private theorem bomCalloutsAligned_mem_right (reqMat : Bool) :
    ∀ (bs : List BomRow) (cs : List CalloutRow),
      bomCalloutsAligned reqMat bs cs = true →
      ∀ c ∈ cs, ∃ b ∈ bs, b.balloon = c.balloon ∧ b.partNumber = c.partNumber ∧ b.qty = c.qty ∧ b.qtyKind = c.qtyKind := by
  intro bs
  induction bs with
  | nil =>
    intro cs h
    cases cs with
    | nil => intro _ hc; cases hc
    | cons _ _ => simp [bomCalloutsAligned] at h
  | cons b bs ih =>
    intro cs h
    cases cs with
    | nil => simp [bomCalloutsAligned] at h
    | cons c cs =>
      simp only [bomCalloutsAligned, Bool.and_eq_true, beq_iff_eq] at h
      rcases h with ⟨⟨⟨⟨⟨hbal, hpn⟩, hqty⟩, hqk⟩, _⟩, htail⟩
      intro x hx
      cases hx with
      | head => exact ⟨b, List.Mem.head bs, hbal, hpn, hqty, hqk⟩
      | tail _ hmem =>
        have ⟨b', hb', rest⟩ := ih cs htail x hmem
        exact ⟨b', List.Mem.tail b hb', rest⟩

private theorem desigsAligned_mem_left :
    ∀ (ss bs : List DesignatorRow),
      desigsAligned ss bs = true →
      ∀ s ∈ ss, ∃ b ∈ bs, b.designator = s.designator ∧ b.partNumber = s.partNumber := by
  intro ss
  induction ss with
  | nil => intro _ _ _ hs; cases hs
  | cons s ss ih =>
    intro bs h
    cases bs with
    | nil => simp [desigsAligned] at h
    | cons b bs =>
      simp only [desigsAligned, Bool.and_eq_true, beq_iff_eq] at h
      rcases h with ⟨⟨hd, hpn⟩, htail⟩
      intro x hx
      cases hx with
      | head => exact ⟨b, List.Mem.head bs, hd.symm, hpn.symm⟩
      | tail _ hmem =>
        have ⟨b', hb', rest⟩ := ih bs htail x hmem
        exact ⟨b', List.Mem.tail b hb', rest⟩

/-- Every modeled CAD part in a qualified RKD package appears in the BOM with identical discrete qty (>=1) & mass. -/
theorem rkd_cad_bom_qty_parity (rc : RkdCharter) (h : String) (pkg : RkdEvidence)
    (hs : RkdPackageSound rc h pkg) (c : CadPartRow) (hc : c ∈ pkg.cadParts) :
    ∃ b ∈ pkg.bomItems, b.partNumber = c.partNumber ∧ b.cadStatus = .modeled ∧ b.qtyKind = .discrete ∧ b.qty ≥ 1 ∧ b.qty = c.qty ∧ b.massEachMg = c.massEachMg := by
  unfold RkdPackageSound rkdCheckBool at hs
  simp only [Bool.and_eq_true] at hs
  have halign : cadBomAligned pkg.cadParts (pkg.bomItems.filter (fun b => b.cadStatus == .modeled)) = true :=
    hs.1.1.1.1.1.1.1.1.1.2
  have ⟨b, hb_filt, rest⟩ := cadBomAligned_mem_left _ _ halign c hc
  exact ⟨b, (List.mem_filter.mp hb_filt).1, rest⟩

/-- No ghost balloon can appear on any drawing in a qualified RKD package (with matching QtyKind). -/
theorem rkd_no_ghost_callout (rc : RkdCharter) (h : String) (pkg : RkdEvidence)
    (hs : RkdPackageSound rc h pkg) (c : CalloutRow) (hc : c ∈ pkg.drawingCallouts) :
    ∃ b ∈ pkg.bomItems, b.balloon = c.balloon ∧ b.partNumber = c.partNumber ∧ b.qty = c.qty ∧ b.qtyKind = c.qtyKind := by
  unfold RkdPackageSound rkdCheckBool at hs
  simp only [Bool.and_eq_true] at hs
  exact bomCalloutsAligned_mem_right rc.requireMaterialOnDraws pkg.bomItems pkg.drawingCallouts hs.1.1.1.1.1.1.1.1.2 c hc

/-- Universal QtyKind discipline: modeled BOM rows are strictly discrete (>= 1),
    and every `asRequired` ("AR") row is non-modeled and explicitly justified in-kernel
    (non-blank `arJustification` string or positive explicit mass allowance `massEachMg > 0`). -/
theorem rkd_qty_kind_discipline (rc : RkdCharter) (h : String) (pkg : RkdEvidence)
    (hs : RkdPackageSound rc h pkg) (b : BomRow) (hb : b ∈ pkg.bomItems) :
    (b.cadStatus = .modeled → b.qtyKind = .discrete ∧ b.qty ≥ 1) ∧
    (b.qtyKind = .asRequired → b.cadStatus ≠ .modeled ∧ (hasNonBlankChar b.arJustification = true ∨ b.massEachMg > 0)) := by
  unfold RkdPackageSound rkdCheckBool at hs
  simp only [Bool.and_eq_true] at hs
  have hall : pkg.bomItems.all bomRowQtyValid = true :=
    hs.1.1.1.1.1.1.1.1.1.1.1.1.2
  have hv := List.all_eq_true.mp hall b hb
  unfold bomRowQtyValid at hv
  cases hst : b.cadStatus <;> cases hqk : b.qtyKind <;> simp [hst, hqk] at hv ⊢
  · exact hv
  · exact hv.2
  · exact hv.2

/-- Every E3/E4 schematic designator maps to a matching BOM designator and an existing BOM part. -/
theorem rkd_schematic_designators_closed (rc : RkdCharter) (h : String) (pkg : RkdEvidence)
    (hs : RkdPackageSound rc h pkg) (d : DesignatorRow) (hd : d ∈ pkg.schematicDesigs) :
    (∃ b ∈ pkg.bomDesigs, b.designator = d.designator ∧ b.partNumber = d.partNumber) ∧
    (∃ p ∈ pkg.bomItems, p.partNumber = d.partNumber) := by
  unfold RkdPackageSound rkdCheckBool at hs
  simp only [Bool.and_eq_true] at hs
  have hdes := desigsAligned_mem_left pkg.schematicDesigs pkg.bomDesigs hs.1.1.1.1.1.2 d hd
  have hin : allDesigsInBom (pkg.bomItems.map (·.partNumber)) pkg.schematicDesigs = true := hs.1.1.1.1.2
  unfold allDesigsInBom at hin
  cases hne : pkg.schematicDesigs with
  | nil => rw [hne] at hd; cases hd
  | cons _ _ =>
    rw [hne] at hin
    simp only [List.isEmpty_cons, Bool.false_eq_true, ↓reduceIte] at hin
    have hcont : (StrTrie.ofList (pkg.bomItems.map (·.partNumber))).contains d.partNumber = true := by
      rw [← hne] at hin
      exact List.all_eq_true.mp hin d hd
    have hpn_mem : d.partNumber ∈ pkg.bomItems.map (·.partNumber) :=
      StrTrie.contains_ofList_mem _ _ hcont
    have ⟨item, hitem_mem, hitem_pn⟩ := List.mem_map.mp hpn_mem
    exact ⟨hdes, item, hitem_mem, hitem_pn⟩

/-- Every declared PDF/CSV/STEP artifact inside a qualified RKD package has a valid 64-hex matching SHA-256. -/
theorem rkd_all_source_digests_verified (rc : RkdCharter) (h : String) (pkg : RkdEvidence)
    (hs : RkdPackageSound rc h pkg) (s : SourceDigestRow) (hmem : s ∈ pkg.sourceDigests) :
    isValidSha256Hex s.expectedSha256 = true ∧ s.expectedSha256 = s.actualSha256 := by
  unfold RkdPackageSound rkdCheckBool at hs
  simp only [Bool.and_eq_true] at hs
  have hall := List.all_eq_true.mp hs.1.1.1.1.1.1.1.1.1.1.1.1.1.1.2 s hmem
  unfold sourceDigestOk at hall
  simp only [Bool.and_eq_true, beq_iff_eq] at hall
  exact hall

end EngCert.Core
