// Package nodelabels binds Graft's "graft.somlab.top" domain schema onto
// github.com/dervgen/solum/core/nodelabels (zero duplicated validation or selector logic).
package nodelabels

import (
	"fmt"
	"strings"

	solumlabels "github.com/dervgen/solum/core/nodelabels"
)

// Domain is the canonical Graft DNS namespace for node scheduling labels.
const Domain = "graft.somlab.top"

// Schema is the preconfigured Graft label schema backed by solum/core/nodelabels.
var Schema = solumlabels.NewSchema(Domain)

// Node label length and selector bounds mirrored from solum/core/nodelabels.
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
	// Well-known read-only platform SDK capability probe label keys (RFC-0035).
	KeySDKXcode   = Domain + "/sdk-xcode"
	KeySDKAndroid = Domain + "/sdk-android"
	KeySDKFlutter = Domain + "/sdk-flutter"
	KeySDKMSBuild = Domain + "/sdk-msbuild"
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

// StandardRoles returns the canonical set of standard node role names.
func StandardRoles() []string { return solumlabels.StandardRoles() }

// IsStandardRole reports whether role is a recognized standard node role.
func IsStandardRole(role string) bool { return solumlabels.IsStandardRole(role) }

func isSDKSystemKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	switch k {
	case KeySDKXcode, KeySDKAndroid, KeySDKFlutter, KeySDKMSBuild:
		return true
	default:
		return strings.HasPrefix(k, Domain+"/sdk-")
	}
}

// IsSystemKey reports whether key belongs to Graft's read-only system probe namespace.
func IsSystemKey(key string) bool { return Schema.IsSystemKey(key) || isSDKSystemKey(key) }

// ValidateKey validates a Kubernetes-style label key.
func ValidateKey(key string) error { return solumlabels.ValidateKey(key) }

// ValidateValue validates a Kubernetes-style label value.
func ValidateValue(val string) error { return solumlabels.ValidateValue(val) }

// NormalizeSlug normalizes s into a lowercase DNS-label slug.
func NormalizeSlug(s string) string { return solumlabels.NormalizeSlug(s) }

// ParseSelector parses a comma-separated label selector expression.
func ParseSelector(expr string) (Selector, error) { return solumlabels.ParseSelector(expr) }

// SanitizeUserLabels validates and filters user-supplied labels under Graft's Schema.
func SanitizeUserLabels(in map[string]string) (map[string]string, error) {
	for k := range in {
		if isSDKSystemKey(k) {
			return nil, fmt.Errorf("nodelabels: label key %q is reserved for read-only system SDK probes", k)
		}
	}
	return Schema.SanitizeUserLabels(in)
}

// BuildHardwareLabels builds read-only hardware probe labels under Graft's Schema.
func BuildHardwareLabels(osName, arch, sandbox string, cpuCores, memGB int, gpu bool, gpuVendor, gpuModel string) map[string]string {
	return Schema.BuildHardwareLabels(osName, arch, sandbox, cpuCores, memGB, gpu, gpuVendor, gpuModel)
}

// MergeEffectiveLabels merges legacy tags, user labels, and authoritative system labels.
func MergeEffectiveLabels(legacy []string, user, sys map[string]string) map[string]string {
	var cleanUser map[string]string
	if len(user) > 0 {
		cleanUser = make(map[string]string, len(user))
		for k, v := range user {
			if !isSDKSystemKey(k) {
				cleanUser[k] = v
			}
		}
	}
	return Schema.MergeEffectiveLabels(legacy, cleanUser, sys)
}
