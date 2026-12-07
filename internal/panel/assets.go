package panel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"time"
)

type browserAsset struct {
	data []byte
	etag string
}

type assetBundle struct {
	files    map[string]browserAsset
	revision string
}

// Every JS module, stylesheet and font in one release has the same base URL,
// so relative imports and font URLs follow the release that referenced them.
func loadAssetBundle(source fs.FS) assetBundle {
	files := make(map[string]browserAsset)
	revision := sha256.New()
	names, err := fs.ReadDir(source, "web")
	if err != nil {
		panic(err)
	}
	for _, entry := range names {
		name := entry.Name()
		switch path.Ext(name) {
		case ".js", ".css", ".woff2":
		default:
			continue
		}
		if entry.IsDir() {
			continue
		}
		data, err := fs.ReadFile(source, "web/"+name)
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(revision, "%s\x00%x\n", name, sum)
		files[name] = browserAsset{data: data, etag: fmt.Sprintf("\"%x\"", sum)}
	}
	return assetBundle{files: files, revision: hex.EncodeToString(revision.Sum(nil))}
}

var panelAssets = loadAssetBundle(assets)

func (b assetBundle) base() string { return "/assets/" + b.revision }

func (b assetBundle) register(mux *http.ServeMux) {
	serve := func(w http.ResponseWriter, r *http.Request) {
		name, revision := r.PathValue("asset"), r.PathValue("rev")
		asset, ok := b.files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch {
		case revision == "":
			w.Header().Set("Cache-Control", "private, no-cache")
		case revision == b.revision:
			w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
		default:
			if len(revision) != sha256.Size*2 {
				http.NotFound(w, r)
				return
			}
			if _, err := hex.DecodeString(revision); err != nil {
				http.NotFound(w, r)
				return
			}
			// Old tabs can still resolve a module after a deployment. Never
			// mark its new contents immutable under the previous revision.
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, b.base()+"/"+name, http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("ETag", asset.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(asset.data))
	}
	mux.HandleFunc("GET /assets/{asset}", serve)
	mux.HandleFunc("GET /assets/{rev}/{asset}", serve)
}
