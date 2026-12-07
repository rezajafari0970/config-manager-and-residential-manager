package panel

import (
	"bytes"
	"encoding/base64"
	"mime"
	"net/http"
	"strings"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/exportname"
)

// The stored identity and proof continue to refer to the original bytes.
// These labels belong only to the presentation produced for a download.
func countryExportLabel(code string) string {
	if code == exportCountryMultiple {
		return "🌐 Multiple Countries"
	}
	if label, ok := exportname.CountryLabel(code); ok {
		return label
	}
	return "🌐 Unknown"
}

func renderCountryExport(raw []byte, code string) ([]byte, error) {
	return exportname.Render(raw, countryExportLabel(code))
}

func setSingleExportTitle(w http.ResponseWriter, label, extension string) {
	setExportTitle(w, label, label+extension)
}

func rawExportFilename(body []byte, code string) string {
	b := bytes.TrimSpace(body)
	first, _, _ := bytes.Cut(b, []byte{'\n'})
	if strings.EqualFold(strings.TrimSpace(string(first)), "[Interface]") {
		// wg-quick derives a Linux interface name from the .conf basename.
		if _, ok := exportname.CountryLabel(code); ok {
			return "wg-" + strings.ToUpper(code) + ".conf"
		}
		if code == exportCountryMultiple {
			return "wg-multi.conf"
		}
		return "wg-unknown.conf"
	}
	if bytes.HasPrefix(b, []byte("{")) {
		return countryExportLabel(code) + ".json"
	}
	return countryExportLabel(code) + ".txt"
}

func setExportTitle(w http.ResponseWriter, label, filename string) {
	w.Header().Set("Content-Disposition", mime.FormatMediaType("inline", map[string]string{"filename": filename}))
	w.Header().Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(label)))
}
