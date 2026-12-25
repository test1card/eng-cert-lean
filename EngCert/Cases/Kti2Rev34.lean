import EngCert.Spec

open EngCert

def charter : Charter := {
  projectName := "KTI2.000.000 Cryogenic Thermal Conductivity Meter",
  requiredModes := ["vacuum_1bar", "modal_structural", "cryo_4K_70K", "assembly_eskd"],
  allowedDetachedParts := ["Koltso_tsentriruyushchee_ISOK200_verkh_01", "Koltso_tsentriruyushchee_ISOK200_razem_01", "Zazhimy_ISOK200_M10_verkh_8sht_01", "Zazhimy_ISOK200_M10_verkh_8sht_02", "Zazhimy_ISOK200_M10_verkh_8sht_03", "Zazhimy_ISOK200_M10_verkh_8sht_04", "Zazhimy_ISOK200_M10_verkh_8sht_05", "Zazhimy_ISOK200_M10_verkh_8sht_06", "Zazhimy_ISOK200_M10_verkh_8sht_07", "Zazhimy_ISOK200_M10_verkh_8sht_08", "Zazhimy_ISOK200_M10_razem_8sht_01", "Zazhimy_ISOK200_M10_razem_8sht_02", "Zazhimy_ISOK200_M10_razem_8sht_03", "Zazhimy_ISOK200_M10_razem_8sht_04", "Zazhimy_ISOK200_M10_razem_8sht_05", "Zazhimy_ISOK200_M10_razem_8sht_06", "Zazhimy_ISOK200_M10_razem_8sht_07", "Zazhimy_ISOK200_M10_razem_8sht_08", "Port_P1_KF40_khomut_nakidnoy", "Port_P2_KF40_khomut_nakidnoy", "Port_P3_KF25_khomut_nakidnoy", "Port_P4_KF25_khomut_nakidnoy", "Port_P4_KF25_khomut_ZJ52T", "Port_P4_KF25_khomut_ZJ27", "Port_P4_KF25_khomut_klapana"],
  requirements := [
    .runParity "R1_vessel_load_ccx" "vacuum_1bar" "vessel_ccx" "reaction_mag_mN" 1286300 10,
    .runParity "R2_vessel_load_mapdl" "vacuum_1bar" "vessel_mapdl" "reaction_mag_mN" 1286300 10,
    .crossSolver "R3_vessel_cross_solver_load" "vacuum_1bar" "vessel_ccx" "vessel_mapdl" "reaction_mag_mN" 10,
    .runParity "R4_vessel_mass_mapdl" "vacuum_1bar" "vessel_mapdl" "mesh_mass_g" 21250 20,
    .runLowerBound "R5_vessel_buckling_sf" "vacuum_1bar" "vessel_mapdl" "buckling_sf_milli" 5000,
    .runUpperBound "R6_vessel_no_single_layer" "vacuum_1bar" "vessel_ccx" "single_layer_pct" 0,
    .runParity "R7_s1_mass_ccx" "modal_structural" "s1_modal_ccx" "mesh_mass_g" 2770 20,
    .runParity "R8_s1_mass_mapdl" "modal_structural" "s1_modal_mapdl" "mesh_mass_g" 2770 20,
    .crossSolver "R9_s1_cross_solver_f1" "modal_structural" "s1_modal_ccx" "s1_modal_mapdl" "mode_1_mHz" 20,
    .runLowerBound "R10_s1_f1_min" "modal_structural" "s1_modal_ccx" "mode_1_mHz" 100000,
    .runParity "R11_s2_mass_ccx" "modal_structural" "s2_modal_ccx" "mesh_mass_g" 6395 20,
    .runLowerBound "R12_s2_f1_min" "modal_structural" "s2_modal_ccx" "mode_1_mHz" 100000,
    .runParity "R13_s1_flange_heat_17W" "cryo_4K_70K" "s1_flange_thermal" "heat_abs_mW" 17000 10,
    .artifactBound "R14_tol_m3_bearing_land" "assembly_eskd" "kti2_tol_dfm" "m3_bearing_land_um" 500 50000,
    .artifactBound "R15_tol_m4_bearing_land" "assembly_eskd" "kti2_tol_dfm" "m4_bearing_land_um" 500 50000,
    .artifactBound "R16_tol_a10_outer_rim_land" "assembly_eskd" "kti2_tol_dfm" "a10_outer_rim_land_um" 500 50000,
    .artifactBound "R17_tol_top_lid_rem_wall" "assembly_eskd" "kti2_tol_dfm" "top_lid_rem_wall_um" 5000 50000,
    .artifactBound "R18_tol_s2_lab_rem_wall" "assembly_eskd" "kti2_tol_dfm" "s2_lab_rem_wall_um" 1500 50000,
    .artifactBound "R19_tol_dfm_all_pass" "assembly_eskd" "kti2_tol_dfm" "all_pass" 1 1,
    .artifactBound "R20_ssot_bom_clean" "assembly_eskd" "kti2_ssot" "bom_discrepancies" 0 0,
    .artifactBound "R21_ssot_status_pass" "assembly_eskd" "kti2_ssot" "status_pass" 1 1
  ]
}

def evidence : EvidencePackage := {
  cad := {
    cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
    totalSolids := 805,
    invalidSolids := 0,
    collisions := 0,
    detachedParts := ["Koltso_tsentriruyushchee_ISOK200_razem_01", "Koltso_tsentriruyushchee_ISOK200_verkh_01", "Port_P1_KF40_khomut_nakidnoy", "Port_P2_KF40_khomut_nakidnoy", "Port_P3_KF25_khomut_nakidnoy", "Port_P4_KF25_khomut_ZJ27", "Port_P4_KF25_khomut_ZJ52T", "Port_P4_KF25_khomut_klapana", "Port_P4_KF25_khomut_nakidnoy", "Zazhimy_ISOK200_M10_razem_8sht_01", "Zazhimy_ISOK200_M10_razem_8sht_02", "Zazhimy_ISOK200_M10_razem_8sht_03", "Zazhimy_ISOK200_M10_razem_8sht_04", "Zazhimy_ISOK200_M10_razem_8sht_05", "Zazhimy_ISOK200_M10_razem_8sht_06", "Zazhimy_ISOK200_M10_razem_8sht_07", "Zazhimy_ISOK200_M10_razem_8sht_08", "Zazhimy_ISOK200_M10_verkh_8sht_01", "Zazhimy_ISOK200_M10_verkh_8sht_02", "Zazhimy_ISOK200_M10_verkh_8sht_03", "Zazhimy_ISOK200_M10_verkh_8sht_04", "Zazhimy_ISOK200_M10_verkh_8sht_05", "Zazhimy_ISOK200_M10_verkh_8sht_06", "Zazhimy_ISOK200_M10_verkh_8sht_07", "Zazhimy_ISOK200_M10_verkh_8sht_08"],
    totalVolumeMm3 := 9866960,
    measurements := [{ key := "bbox_x_um", value := 376800 }, { key := "bbox_y_um", value := 551700 }, { key := "bbox_z_um", value := 869000 }, { key := "max_solid_volume_mm3", value := 3605790 }, { key := "min_solid_volume_mm3", value := 1 }, { key := "total_volume_mm3", value := 9866960 }]
  },
  runs := [
    {
      runId := "vessel_ccx",
      mode := "vacuum_1bar",
      solver := "CalculiX",
      artifactSha256 := "0c5e31104aef1e27ba865b75a093e9217b1d78e656cd86ce6ee992a70d5ef301",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      metrics := [{ key := "reaction_mag_mN", value := 1285829 }, { key := "rf_boundary_coverage_permille", value := 1000 }, { key := "single_layer_pct", value := 0 }]
    },
    {
      runId := "vessel_mapdl",
      mode := "vacuum_1bar",
      solver := "Ansys MAPDL",
      artifactSha256 := "5fbe2f3aeb54d9e1ad5f021f1acb30ef33db6561e41287d75fafc47b7acae41d",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      metrics := [{ key := "buckling_sf_milli", value := 7036 }, { key := "mesh_mass_g", value := 21252 }, { key := "reaction_mag_mN", value := 1286319 }]
    },
    {
      runId := "s1_modal_ccx",
      mode := "modal_structural",
      solver := "CalculiX",
      artifactSha256 := "ccbdad7fbca8dee4558a0f1dc648cbb13547b1bf0fad7f95a77702ee3a26957d",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      metrics := [{ key := "mesh_mass_g", value := 2763 }, { key := "mode_1_mHz", value := 359188 }]
    },
    {
      runId := "s1_modal_mapdl",
      mode := "modal_structural",
      solver := "Ansys MAPDL",
      artifactSha256 := "80b23d81a1afb77bbef92707d5d35280c69664a62468a45c7d0a5e315da956e9",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      metrics := [{ key := "mesh_mass_g", value := 2776 }, { key := "mode_1_mHz", value := 359188 }, { key := "reaction_mag_mN", value := 136093 }]
    },
    {
      runId := "s2_modal_ccx",
      mode := "modal_structural",
      solver := "CalculiX",
      artifactSha256 := "f17c261083ae930d430c06b1ff37af1e0d8ae37604ceaeb0d67c4f4cf1716721",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      metrics := [{ key := "mesh_mass_g", value := 6380 }, { key := "mode_1_mHz", value := 118047 }]
    },
    {
      runId := "s1_flange_thermal",
      mode := "cryo_4K_70K",
      solver := "CalculiX",
      artifactSha256 := "530c124892a4d5b4002e22f2b778f29aceeca652de99bb6487aa5e4be197cfdd",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      runCompleted := true,
      solverErrors := 0,
      metrics := [{ key := "heat_abs_mW", value := 17000 }, { key := "heat_net_mW", value := (-17000) }]
    }
  ],
  gci := [

  ],
  artifacts := [
    {
      artifactId := "kti2_tol_dfm",
      mode := "assembly_eskd",
      kind := "tolerance_dfm",
      artifactSha256 := "ee6ee3a9aa0b4d209b26e0b37f72f58b53b23c9b8f4a6455aca142444148d830",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      metrics := [{ key := "a10_outer_rim_land_um", value := 2375 }, { key := "all_pass", value := 1 }, { key := "m3_bearing_land_um", value := 800 }, { key := "m4_bearing_land_um", value := 900 }, { key := "s2_lab_rem_wall_um", value := 1768 }, { key := "top_lid_rem_wall_um", value := 5747 }]
    },
    {
      artifactId := "kti2_ssot",
      mode := "assembly_eskd",
      kind := "ssot",
      artifactSha256 := "5ca3446648cff81420c0e638261c93b3e0a2dc9d6b5699643a5f532c13008bdf",
      cadHash := "8ed4e8a4487cb4363055a2be5d134e8081fc9d1722bc63d69a4891e71eb458fb",
      metrics := [{ key := "bom_discrepancies", value := 0 }, { key := "status_pass", value := 1 }]
    }
  ]
}

theorem certificate : QualifiedPackage charter evidence := by
  decide

#print axioms certificate
