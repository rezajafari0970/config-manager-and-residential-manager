package exportname

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
)

// Interpret envelopes with the same bounded decoder as the importer. Reapply
// the original layers so a percent-encoding or base64-only client can continue
// consuming the same subscription after its profile titles change.
func renderEnvelope(raw []byte, label string) ([]byte, error) {
	decoded, err := probe.DecodeEnvelope(raw)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(decoded, []byte("{")) {
		return nil, errors.New("unsupported export profile format")
	}
	named, err := renderJSON(decoded, label)
	if err != nil {
		return nil, err
	}
	return wrapLike(raw, named, label, 0)
}

func wrapLike(source, named []byte, label string, depth int) ([]byte, error) {
	source = bytes.TrimSpace(source)
	if depth >= 6 || len(source) == 0 {
		return nil, errors.New("invalid export envelope nesting")
	}
	switch source[0] {
	case '{':
		return named, nil
	case '"':
		var quoted string
		if err := json.Unmarshal(source, &quoted); err != nil {
			return nil, err
		}
		inner, err := wrapLike([]byte(quoted), named, label, depth+1)
		if err != nil {
			return nil, err
		}
		return json.Marshal(string(inner))
	}
	s := string(source)
	prefix, fragment := "", ""
	if scheme, rest, ok := strings.Cut(s, "://"); ok {
		switch strings.ToLower(scheme) {
		case "json", "custom", "httpcustom", "napsternet":
			prefix = scheme + "://"
			s, _, _ = strings.Cut(rest, "#")
			fragment = "#" + url.PathEscape(label)
		}
	}
	if strings.Contains(s, "%") {
		unescaped, err := url.PathUnescape(s)
		if err != nil {
			return nil, err
		}
		if unescaped != s {
			inner, err := wrapLike([]byte(unescaped), named, label, depth+1)
			if err != nil {
				return nil, err
			}
			return []byte(prefix + url.PathEscape(string(inner)) + fragment), nil
		}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		decoded, err := encoding.DecodeString(s)
		if err != nil {
			continue
		}
		inner, err := wrapLike(decoded, named, label, depth+1)
		if err != nil {
			return nil, err
		}
		return []byte(prefix + encoding.EncodeToString(inner) + fragment), nil
	}
	return nil, errors.New("invalid export envelope encoding")
}
