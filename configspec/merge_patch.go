package configspec

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	maxPatchDepth = 16
)

var (
	// ErrPatchTooDeep indicates a JSON merge patch exceeded max nesting depth.
	ErrPatchTooDeep = errors.New("configspec: patch exceeds maximum nesting depth")
	// ErrInvalidPatchValue indicates a patch contained non-finite numbers or ambiguous keys.
	ErrInvalidPatchValue = errors.New("configspec: invalid patch value or ambiguous key")
)

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

// normalizeValue deep-copies typed Go maps/slices into canonical JSON-like trees while
// enforcing nesting depth, rejecting non-finite numbers, rejecting non-ASCII keys, and
// rejecting case-folded duplicate sibling keys that could shadow fields in encoding/json.
func normalizeValue(v any, depth int) (any, error) {
	if depth > maxPatchDepth {
		return nil, ErrPatchTooDeep
	}
	switch val := v.(type) {
	case nil, bool, string, int, int32, int64, uint, uint32, uint64:
		return val, nil
	case float64:
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil, fmt.Errorf("%w: non-finite float64", ErrInvalidPatchValue)
		}
		return val, nil
	case float32:
		if math.IsNaN(float64(val)) || math.IsInf(float64(val), 0) {
			return nil, fmt.Errorf("%w: non-finite float32", ErrInvalidPatchValue)
		}
		return val, nil
	case json.Number:
		f, err := val.Float64()
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return nil, fmt.Errorf("%w: invalid json.Number %q", ErrInvalidPatchValue, val.String())
		}
		return val, nil
	case []string:
		out := make([]any, len(val))
		for i, s := range val {
			out[i] = s
		}
		return out, nil
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			norm, err := normalizeValue(item, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	case map[string]string:
		out := make(map[string]any, len(val))
		seenFold := make(map[string]string, len(val))
		for _, k := range sortedStringMapKeys(val) {
			if !isASCII(k) {
				return nil, fmt.Errorf("%w: non-ASCII key %q", ErrInvalidPatchValue, k)
			}
			fl := strings.ToLower(k)
			if prev, dup := seenFold[fl]; dup {
				return nil, fmt.Errorf("%w: ambiguous case-colliding keys %q and %q", ErrInvalidPatchValue, prev, k)
			}
			seenFold[fl] = k
			out[k] = val[k]
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(val))
		seenFold := make(map[string]string, len(val))
		for _, k := range sortedKeys(val) {
			if !isASCII(k) {
				return nil, fmt.Errorf("%w: non-ASCII key %q", ErrInvalidPatchValue, k)
			}
			fl := strings.ToLower(k)
			if prev, dup := seenFold[fl]; dup {
				return nil, fmt.Errorf("%w: ambiguous case-colliding keys %q and %q", ErrInvalidPatchValue, prev, k)
			}
			seenFold[fl] = k
			norm, err := normalizeValue(val[k], depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	default:
		// Fall back to JSON normalization for typed structs/slices from Go callers.
		raw, err := json.Marshal(val)
		if err != nil {
			return nil, fmt.Errorf("%w: unsupported value type %T", ErrInvalidPatchValue, val)
		}
		var generic any
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if err := dec.Decode(&generic); err != nil {
			return nil, fmt.Errorf("%w: decode normalized value: %w", ErrInvalidPatchValue, err)
		}
		return normalizeValue(generic, depth)
	}
}

func normalizeMap(in map[string]any) (map[string]any, error) {
	if in == nil {
		return map[string]any{}, nil
	}
	norm, err := normalizeValue(in, 0)
	if err != nil {
		return nil, err
	}
	m, ok := norm.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: expected object", ErrInvalidPatchValue)
	}
	return m, nil
}

// ApplyMergePatch applies an RFC 7396 JSON Merge Patch to a deep copy of base without aliasing patch.
func ApplyMergePatch(base, patch map[string]any) (map[string]any, error) {
	clonedBase, err := normalizeMap(base)
	if err != nil {
		return nil, err
	}
	clonedPatch, err := normalizeMap(patch)
	if err != nil {
		return nil, err
	}
	res, err := mergeRecursive(clonedBase, clonedPatch, 0)
	if err != nil {
		return nil, err
	}
	out, ok := res.(map[string]any)
	if !ok {
		return map[string]any{}, nil
	}
	return out, nil
}

func mergeRecursive(target, patch any, depth int) (any, error) {
	if depth > maxPatchDepth {
		return nil, ErrPatchTooDeep
	}
	pMap, isObj := patch.(map[string]any)
	if !isObj {
		return patch, nil
	}
	tMap, tIsObj := target.(map[string]any)
	if !tIsObj || tMap == nil {
		tMap = make(map[string]any, len(pMap))
	}
	for k, v := range pMap {
		if v == nil {
			delete(tMap, k)
			continue
		}
		next, err := mergeRecursive(tMap[k], v, depth+1)
		if err != nil {
			return nil, err
		}
		tMap[k] = next
	}
	return tMap, nil
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedStringMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isSubsetOfMapKeys(sub, super map[string]bool) bool {
	for k := range sub {
		if !super[k] {
			return false
		}
	}
	return true
}
