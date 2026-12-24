package toolspec

import (
	"strings"
	"testing"
)

func TestBuiltinToolchainsInvariants(t *testing.T) {
	list := BuiltinToolchains()
	if len(list) == 0 {
		t.Fatal("BuiltinToolchains returned empty list")
	}
	seen := make(map[string]bool, len(list))
	for _, spec := range list {
		if spec.ID == "" || strings.ToLower(spec.ID) != spec.ID {
			t.Fatalf("invalid toolchain id %q", spec.ID)
		}
		if seen[spec.ID] {
			t.Fatalf("duplicate toolchain id %q", spec.ID)
		}
		seen[spec.ID] = true
		if len(spec.ProbeBinaries) == 0 {
			t.Fatalf("toolchain %q missing probe_binaries", spec.ID)
		}
		if spec.MinDiskMB <= 0 {
			t.Fatalf("toolchain %q must declare positive min_disk_mb", spec.ID)
		}
		switch spec.Layer {
		case ToolchainLayerUserSpace:
			if spec.RiskTier != "B" {
				t.Fatalf("user_space toolchain %q has risk tier %q, want B", spec.ID, spec.RiskTier)
			}
		case ToolchainLayerSystemPkg:
			if spec.RiskTier != "C" {
				t.Fatalf("system_pkg toolchain %q has risk tier %q, want C", spec.ID, spec.RiskTier)
			}
			if len(spec.Packages) == 0 {
				t.Fatalf("system_pkg toolchain %q missing OS package mappings", spec.ID)
			}
		default:
			t.Fatalf("toolchain %q has invalid layer %q", spec.ID, spec.Layer)
		}
	}
}

func TestPlanToolchainInstallSecurityGates(t *testing.T) {
	// User-space bundle succeeds without system pkg opt-in.
	plan, err := PlanToolchainInstall(
		[]string{"rust", "python-uv", "node-ts", "gh"},
		map[string]string{"rust": "1.84.0", "python-uv": "3.12"},
		"apt",
		false,
	)
	if err != nil {
		t.Fatalf("PlanToolchainInstall(user_space): %v", err)
	}
	if len(plan.Items) != 4 || plan.HighestRiskTier != "B" || plan.RequiresOOBApprove {
		t.Fatalf("unexpected user_space plan: %+v", plan)
	}

	// System package bundle is denied when allowSystemPkg=false.
	if _, err := PlanToolchainInstall([]string{"cpp-clang-llvm"}, nil, "apt", false); err == nil || !strings.Contains(err.Error(), string(ErrCodeToolchainInstallDenied)) {
		t.Fatalf("expected E_TOOLCHAIN_INSTALL_DENIED, got %v", err)
	}

	// System package bundle succeeds when allowSystemPkg=true and escalates to Tier C + OOB approval.
	sysPlan, err := PlanToolchainInstall([]string{"cpp-gcc", "cpp-clang-llvm"}, nil, "apt", true)
	if err != nil {
		t.Fatalf("PlanToolchainInstall(system_pkg): %v", err)
	}
	if sysPlan.HighestRiskTier != "C" || !sysPlan.RequiresOOBApprove || len(sysPlan.Items) != 2 {
		t.Fatalf("unexpected system_pkg plan: %+v", sysPlan)
	}

	// Arbitrary package injection is rejected.
	if _, err := PlanToolchainInstall([]string{"curl; rm -rf /"}, nil, "apt", true); err == nil || !strings.Contains(err.Error(), string(ErrCodeToolchainUnknown)) {
		t.Fatalf("expected E_TOOLCHAIN_UNKNOWN for arbitrary package, got %v", err)
	}

	// Shell metacharacter in version pin is rejected.
	if _, err := PlanToolchainInstall([]string{"rust"}, map[string]string{"rust": "1.84.0; id"}, "apt", false); err == nil || !strings.Contains(err.Error(), string(ErrCodeInvalidParams)) {
		t.Fatalf("expected E_INVALID_PARAMS for malicious version, got %v", err)
	}
}
