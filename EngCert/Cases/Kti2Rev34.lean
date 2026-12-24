/-
  AUTO-GENERATED from real KTI2 artifacts by bridge/emit_kti2_evidence.py.
  DO NOT hand-edit numbers; regenerate from raw solver/CAD/SSOT files.
-/
import EngCert.Spec

namespace EngCert.Cases.Kti2Rev34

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

def kti2Rev34Evidence : EvidencePackage := {
  cad := {
    cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
    totalSolids := 805,
    invalidSolids := 0,
    staticCollisions := 0,
    detachedFragments := 0,
    joints := [
      { name := "M4_A10_with_KTI2_000_014", washerODUm := 10400, springODUm := 10000, washerInnerOverlapUm := 1250, threadMarginUm := 2600 },
      { name := "M3_A8_B8_with_KTI2_000_015", washerODUm := 8200, springODUm := 8000, washerInnerOverlapUm := 850, threadMarginUm := 2500 },
      { name := "EK4_EK5_TO220_stepped_KTI2_000_013", washerODUm := 8400, springODUm := 8000, washerInnerOverlapUm := 850, threadMarginUm := 3200 }
    ]
  },
  modeChecks := [
    { mode := "ambient_300K", passed := true, source := "o1_thermomech_summary.json" },
    { mode := "vacuum_1bar", passed := true, source := "vessel_rev3_mapdl_fine.out" },
    { mode := "cryo_4K_70K", passed := true, source := "o1_thermomech_summary.json + s1_flange" },
    { mode := "warmup_305K", passed := true, source := "mechdfx_cots_report.json (18/18 PASS)" }
  ],
  femRuns := [
    {
      caseId := "vessel_001_static_ccx_fine",
      solver := "CalculiX",
      artifactSha256 := "0c5e31104aef1e27ba865b75a093e9217b1d78e656cd86ce6ee992a70d5ef301",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := some (1286300),
      measuredLoadMN := 1285829,
      cadRefMassG := none,
      meshMassG := 0,
      expectedHeatMW := none,
      measuredHeatMW := 0
    },
    {
      caseId := "vessel_001_static_buckle_mapdl_fine",
      solver := "Ansys MAPDL",
      artifactSha256 := "5fbe2f3aeb54d9e1ad5f021f1acb30ef33db6561e41287d75fafc47b7acae41d",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := some (1286300),
      measuredLoadMN := 1286319,
      cadRefMassG := some (21250),
      meshMassG := 21252,
      expectedHeatMW := none,
      measuredHeatMW := 0
    },
    {
      caseId := "stage1_shield_modal_ccx_fine",
      solver := "CalculiX",
      artifactSha256 := "ccbdad7fbca8dee4558a0f1dc648cbb13547b1bf0fad7f95a77702ee3a26957d",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := none,
      measuredLoadMN := 0,
      cadRefMassG := some (2770),
      meshMassG := 2763,
      expectedHeatMW := none,
      measuredHeatMW := 0
    },
    {
      caseId := "stage1_shield_modal_mapdl_fine",
      solver := "Ansys MAPDL",
      artifactSha256 := "80b23d81a1afb77bbef92707d5d35280c69664a62468a45c7d0a5e315da956e9",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := none,
      measuredLoadMN := 0,
      cadRefMassG := some (2770),
      meshMassG := 2776,
      expectedHeatMW := none,
      measuredHeatMW := 0
    },
    {
      caseId := "stage2_lantern_modal_ccx_fine",
      solver := "CalculiX",
      artifactSha256 := "f17c261083ae930d430c06b1ff37af1e0d8ae37604ceaeb0d67c4f4cf1716721",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := none,
      measuredLoadMN := 0,
      cadRefMassG := some (6395),
      meshMassG := 6380,
      expectedHeatMW := none,
      measuredHeatMW := 0
    },
    {
      caseId := "s1_flange_thermal_17W_ccx",
      solver := "CalculiX",
      artifactSha256 := "530c124892a4d5b4002e22f2b778f29aceeca652de99bb6487aa5e4be197cfdd",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      singleLayerWallPct := 0,
      expectedLoadMN := none,
      measuredLoadMN := 0,
      cadRefMassG := none,
      meshMassG := 0,
      expectedHeatMW := some (17000),
      measuredHeatMW := 17000
    }
  ],
  minBucklingSFMilli := 7036,
  minModalFreqMHz := 118048,
  docs := {
    cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
    bomDiscrepancies := 0,
    forbiddenTokens := 0,
    calloutCoveragePct := 100,
    sourceArtifactHashesValid := true
  }
}

theorem kti2Rev34_qualified : QualifiedPackage kti2Charter kti2Rev34Evidence := by
  decide

#print axioms kti2Rev34_qualified

end EngCert.Cases.Kti2Rev34
