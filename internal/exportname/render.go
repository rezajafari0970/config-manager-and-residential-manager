package exportname

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

// Render gives the exported copy its client-visible display name. Callers must
// keep source payloads, validated candidates, and evidence digests immutable.
func Render(raw []byte, label string) ([]byte, error) {
	if label == "" || strings.TrimSpace(label) != label || strings.IndexFunc(label, unicode.IsControl) >= 0 {
		return nil, errors.New("invalid export label")
	}
	if len(raw) > repair.MaxBytes {
		return nil, errors.New("export profile exceeds size limit")
	}
	body := bytes.TrimSpace(raw)
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return nil, errors.New("empty export profile")
	}
	if body[0] == '{' {
		return renderJSON(body, label)
	}
	s := string(body)
	line, _, _ := strings.Cut(s, "\n")
	if strings.EqualFold(strings.TrimSpace(line), "[interface]") {
		return renderWireGuardINI(s, label), nil
	}
	scheme, payload, hasScheme := strings.Cut(s, "://")
	fragment := "#" + url.PathEscape(label)
	if hasScheme {
		switch strings.ToLower(scheme) {
		case "vless", "trojan", "ss", "wireguard", "wg":
			head, _, _ := strings.Cut(s, "#")
			return []byte(head + fragment), nil
		case "vmess":
			encoded, _, hasFragment := strings.Cut(payload, "#")
			if strings.Contains(encoded, "@") { // URI-form VMess has a conventional fragment.
				return []byte(scheme + "://" + encoded + fragment), nil
			}
			encoded, err := url.PathUnescape(encoded)
			if err != nil {
				return nil, errors.New("invalid VMess export payload escape")
			}
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				decoded, err := enc.DecodeString(encoded)
				if err != nil {
					continue
				}
				named, err := setVMessName(decoded, label)
				if err != nil {
					return nil, err
				}
				result := scheme + "://" + enc.EncodeToString(named)
				if hasFragment {
					result += fragment
				}
				return []byte(result), nil
			}
			return nil, errors.New("invalid VMess export payload")
		case "json", "custom", "httpcustom", "napsternet":
			return renderEnvelope(body, label)
		}
	}
	// Collectors can also retain unadorned base64, percent-escaped or nested
	// quoted JSON envelopes. The shared decoder applies the ingestion limits.
	return renderEnvelope(body, label)
}

func renderJSON(raw []byte, label string) ([]byte, error) {
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))
	if !json.Valid(raw) {
		raw = repair.StripTrailingCommas(raw)
		if !json.Valid(raw) {
			return nil, errors.New("invalid export JSON object")
		}
	}
	if len(raw) == 0 || raw[0] != '{' {
		return nil, errors.New("invalid export JSON object")
	}
	// Xray outbounds use "protocol", and sing-box outbounds/endpoints use
	// "type". Decoding only these fields avoids interpreting Xray settings.
	type member struct {
		Type     json.RawMessage
		Protocol json.RawMessage
	}
	var shape struct {
		Outbounds []member
		Endpoints []member
	}
	// A custom Xray input can carry an unrelated optional field of any type.
	// Only a native string type without Xray's protocol selects sing-box.
	_ = json.Unmarshal(raw, &shape)
	isNative := func(items []member) bool {
		if len(items) == 0 || len(items[0].Protocol) > 0 {
			return false
		}
		t := items[0].Type
		return len(t) > 2 && t[0] == '"'
	}
	if isNative(shape.Outbounds) || (len(shape.Outbounds) == 0 && isNative(shape.Endpoints)) {
		return renderNative(raw, label)
	}
	return setJSONField(raw, "remarks", label)
}

func setVMessName(raw []byte, label string) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) {
		return nil, errors.New("invalid VMess export object")
	}
	return setJSONField(raw, "ps", label, "name", "test_name")
}

// The decoder owns the input buffer. Only the exact span of each value is
// needed to splice a label; storing a RawMessage copies whole outbound arrays.
type exportValueLength int

func (n *exportValueLength) UnmarshalJSON(b []byte) error {
	*n = exportValueLength(len(b))
	return nil
}

// Replace a top-level metadata value without decoding/re-encoding any
// connection options, including numeric values and nested fields of that name.
func setJSONField(raw []byte, field, value string, aliases ...string) ([]byte, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("expected export object")
	}
	insert := int(d.InputOffset())
	hasFields := d.More()
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	// Some older subscriptions repeat a metadata key. Keep the spelling,
	// ordering and unrelated bytes but give every copy the same title.
	type span struct{ start, end int }
	var fields []span
	foundCanonical := false
	var length exportValueLength
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, err
		}
		key, _ := token.(string)
		if err := d.Decode(&length); err != nil {
			return nil, err
		}
		if strings.EqualFold(key, field) || slices.Contains(aliases, strings.ToLower(key)) {
			end := int(d.InputOffset())
			fields = append(fields, span{end - int(length), end})
			if key == field {
				foundCanonical = true
			}
		}
	}
	copied := 0
	updated := make([]byte, 0, len(raw)+len(encoded))
	if !foundCanonical {
		key, _ := json.Marshal(field)
		updated = append(updated, raw[:insert]...)
		updated = append(updated, key...)
		updated = append(updated, ':')
		updated = append(updated, encoded...)
		if hasFields {
			updated = append(updated, ',')
		}
		copied = insert
	}
	for _, field := range fields {
		updated = append(updated, raw[copied:field.start]...)
		updated = append(updated, encoded...)
		copied = field.end
	}
	return append(updated, raw[copied:]...), nil
}

// WireGuard INI has no interoperable title directive. Comments are accepted by
// wg-quick; file downloads additionally carry the title in the HTTP filename.
func renderWireGuardINI(raw, label string) []byte {
	head, rest, _ := strings.Cut(raw, "\n")
	ending := "\n"
	if strings.HasSuffix(head, "\r") {
		ending = "\r\n"
		head = strings.TrimSuffix(head, "\r")
	}
	lines := strings.Split(rest, "\n")
	found := false
	for i, line := range lines {
		key, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		comment := strings.TrimSpace(key)
		if ok && (strings.HasPrefix(comment, "#") || strings.HasPrefix(comment, ";")) && strings.EqualFold(strings.TrimSpace(comment[1:]), "Name") {
			lines[i] = "# Name = " + label
			if strings.HasSuffix(line, "\r") {
				lines[i] += "\r"
			}
			found = true
		}
	}
	if found {
		return []byte(head + ending + strings.Join(lines, "\n"))
	}
	return []byte(head + ending + "# Name = " + label + ending + rest)
}
