// Package nodelabels binds Graft's "graft.somlab.top" domain schema onto
// github.com/dervgen/solum/core/nodelabels (zero duplicated validation or selector logic).
package nodelabels

import solumlabels "github.com/dervgen/solum/core/nodelabels"

// Domain is the canonical Graft DNS namespace for node scheduling labels.
const Domain = "graft.somlab.top"

// Schema is the preconfigured Graft label schema backed by solum/core/nodelabels.
var Schema = solumlabels.NewSchema(Domain)

const (
	MaxLabels        = solumlabels.MaxLabels
	MaxPrefixLen     = solumlabels.MaxPrefixLen
	MaxNameLen       = solumlabels.MaxNameLen
	MaxValueLen      = solumlabels.MaxValueLen
	MaxSelectorTerms = solumlabels.MaxSelectorTerms
)

// Well-known read-only Graft system/hardware probe label keys.
const (
	KeyOS        = Domain + "/os"
	KeyArch      = Domain + "/arch"
	KeySandbox   = Domain + "/sandbox"
	KeyCPUCores  = Domain + "/cpu-cores"
	KeyMemoryGB  = Domain + "/memory-gb"
	KeyGPU       = Domain + "/gpu"
	KeyGPUVendor = Domain + "/gpu-vendor"
	KeyGPUModel  = Domain + "/gpu-model"
)

// Well-known optional Graft role, topology, and legacy migration label keys/prefixes.
const (
	RolePrefix        = "node-role." + Domain + "/"
	RoleLightDev      = RolePrefix + "light-dev"
	RoleDev           = RolePrefix + "dev"
	RoleCompute       = RolePrefix + "compute"
	RoleGPU           = RolePrefix + "gpu"
	RoleBuild         = RolePrefix + "build"
	RoleReview        = RolePrefix + "review"
	RolePR            = RolePrefix + "pr"
	KeyTopologyEnv    = "topology." + Domain + "/env"
	KeyTopologyRegion = "topology." + Domain + "/region"
	LegacyPrefix      = "legacy." + Domain + "/"
)

// Selector aliases solum/core/nodelabels.Selector.
type Selector = solumlabels.Selector

func StandardRoles() []string                     { return solumlabels.StandardRoles() }
func IsStandardRole(role string) bool             { return solumlabels.IsStandardRole(role) }
func IsSystemKey(key string) bool                 { return Schema.IsSystemKey(key) }
func ValidateKey(key string) error                { return solumlabels.ValidateKey(key) }
func ValidateValue(val string) error              { return solumlabels.ValidateValue(val) }
func NormalizeSlug(s string) string               { return solumlabels.NormalizeSlug(s) }
func ParseSelector(expr string) (Selector, error) { return solumlabels.ParseSelector(expr) }
func SanitizeUserLabels(in map[string]string) (map[string]string, error) {
	return Schema.SanitizeUserLabels(in)
}

func BuildHardwareLabels(osName, arch, sandbox string, cpuCores, memGB int, gpu bool, gpuVendor, gpuModel string) map[string]string {
	return Schema.BuildHardwareLabels(osName, arch, sandbox, cpuCores, memGB, gpu, gpuVendor, gpuModel)
}

func MergeEffectiveLabels(legacy []string, user, sys map[string]string) map[string]string {
	return Schema.MergeEffectiveLabels(legacy, user, sys)
}
