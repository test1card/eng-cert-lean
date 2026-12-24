/-
  AUTO-GENERATED from real KTI2 artifacts by bridge/emit_kti2_evidence.py.
  DO NOT hand-edit numbers; regenerate from raw solver/CAD/SSOT files.
-/
import EngCert.Spec

namespace EngCert.Cases.Kti2Rev2

def kti2Charter : Charter := {
  projectName := "KTI2.000.000 Cryogenic Thermal Conductivity Meter",
  requiredModes := ["ambient_300K", "vacuum_1bar", "cryo_4K_70K", "warmup_305K"],
  loadTolPermille := 10,
  massTolPermille := 20,
  heatTolPermille := 10,
  reqBucklingSFMilli := 5000,
  reqModalFreqMHz := 100000,
  minThreadMarginUm := 1500
}

def kti2Rev2Evidence : EvidencePackage := {
  cad := {
    cadHash := "b750c3bc0f44faa0db5b1ebbb63fb5cf35c7ab392a652a8f5d4e5bff9eff8fb3",
    totalSolids := 440,
    invalidSolids := 0,
    staticCollisions := 0,
    detachedFragments := 4,
    joints := [
      { name := "M4_A10_on_DIN125_A4_3_overhang", washerODUm := 9000, springODUm := 10000, washerInnerOverlapUm := -100, threadMarginUm := 1800 },
      { name := "EK4_EK5_TO220_smooth_000_013_overhang", washerODUm := 6400, springODUm := 8000, washerInnerOverlapUm := 400, threadMarginUm := 1200 }
    ]
  },
  modeChecks := [
    { mode := "ambient_300K", passed := true, source := "rev2_static" },
    { mode := "vacuum_1bar", passed := true, source := "vessel_fine_static.dat" },
    { mode := "warmup_305K", passed := true, source := "rev2_warmup" }
  ],
  femRuns := [
    {
      caseId := "vessel_001_rev2_static_ccx",
      solver := "CalculiX",
      artifactSha256 := "a2e86c34f27a89e87dead75b82d05c26f80962759aa2b265a22215ea22969006",
      cadHash := "b750c3bc0f44faa0db5b1ebbb63fb5cf35c7ab392a652a8f5d4e5bff9eff8fb3",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 34,
      expectedLoadMN := some (1286300),
      measuredLoadMN := 776734,
      cadRefMassG := none,
      meshMassG := 0,
      expectedHeatMW := none,
      measuredHeatMW := 0
    },
    {
      caseId := "stage2_lantern_rev2_stale_modal",
      solver := "CalculiX",
      artifactSha256 := "a09715be4f71b73ce04ea64222f657aada8d72ed858142b2b3384c2683a0cd37",
      cadHash := "3a75de6aad8adbe8bb22451c0f51ffe4aa02cd075a83b83debd3b482c605ef2d",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := none,
      measuredLoadMN := 0,
      cadRefMassG := some (6395),
      meshMassG := 5789,
      expectedHeatMW := none,
      measuredHeatMW := 0
    }
  ],
  minBucklingSFMilli := 1950,
  minModalFreqMHz := 112599,
  docs := {
    cadHash := "3a75de6aad8adbe8bb22451c0f51ffe4aa02cd075a83b83debd3b482c605ef2d",
    bomDiscrepancies := 14,
    forbiddenTokens := 12,
    calloutCoveragePct := 68,
    sourceArtifactHashesValid := false
  }
}

theorem kti2Rev2_rejected : ¬ QualifiedPackage kti2Charter kti2Rev2Evidence := by
  decide

#print axioms kti2Rev2_rejected
#eval diagnosePackage kti2Charter kti2Rev2Evidence

end EngCert.Cases.Kti2Rev2
