package exportname

import (
	"bytes"
	"encoding/json"
)

// Native sing-box rejects profile metadata in the JSON root. A single local
// outbound/endpoint can carry the title in its tag if all references to that
// tag can be moved together. More complex graphs keep their original body and
// use the per-profile download title. Never rename tags in unrelated namespaces.
func renderNative(raw []byte, label string) ([]byte, error) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return nil, err
	}
	outbounds, _ := root["outbounds"].([]any)
	endpoints, _ := root["endpoints"].([]any)
	members := append(append([]any(nil), outbounds...), endpoints...)
	if len(members) != 1 {
		return bytes.Clone(raw), nil
	}
	node, ok := members[0].(map[string]any)
	if !ok {
		return bytes.Clone(raw), nil
	}
	route, _ := root["route"].(map[string]any)
	if rulesets, _ := route["rule_set"].([]any); len(rulesets) != 0 {
		// External rule sets can reference tags outside the serialized graph.
		return bytes.Clone(raw), nil
	}
	old, _ := node["tag"].(string)
	if old == label || hasNativeString(root, label) {
		return bytes.Clone(raw), nil
	}
	if old == "" {
		// Missing sing-box tags use a zero-based index as their implicit name.
		old = "0"
	}
	node["tag"] = label
	replaceTag(route, "final", old, label)
	replaceRuleTags(route["rules"], old, label)
	dns, _ := root["dns"].(map[string]any)
	replaceRuleTags(dns["rules"], old, label)
	servers, _ := dns["servers"].([]any)
	for _, server := range servers {
		s, _ := server.(map[string]any)
		replaceTag(s, "detour", old, label)
	}
	if hasNativeString(root, old) {
		// An extension or additional namespace retains the same literal. Its
		// meaning is not inferred from an arbitrary key.
		return bytes.Clone(raw), nil
	}
	return json.Marshal(root)
}

func replaceRuleTags(rules any, old, label string) {
	items, _ := rules.([]any)
	for _, item := range items {
		rule, _ := item.(map[string]any)
		replaceTag(rule, "outbound", old, label)
		replaceRuleTags(rule["rules"], old, label)
	}
}

func replaceTag(m map[string]any, key, old, label string) {
	switch v := m[key].(type) {
	case string:
		if v == old {
			m[key] = label
		}
	case []any:
		for i, member := range v {
			if member == old {
				v[i] = label
			}
		}
	}
}

func hasNativeString(v any, needle string) bool {
	switch item := v.(type) {
	case string:
		return item == needle
	case map[string]any:
		for k, x := range item {
			// These are connection settings, never references to an outbound.
			// A common input is {"type":"trojan","tag":"trojan"}.
			switch k {
			case "type", "protocol", "password", "uuid", "private_key", "public_key",
				"pre_shared_key", "server_name", "headers", "path":
				continue
			}
			if hasNativeString(x, needle) {
				return true
			}
		}
	case []any:
		for _, x := range item {
			if hasNativeString(x, needle) {
				return true
			}
		}
	}
	return false
}
