package panel

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

func TestBrowserModuleImportsAreServed(t *testing.T) {
	app, e := NewServer(testStore(t), "https://panel.example")
	if e != nil {
		t.Fatal(e)
	}
	h := app.Handler()
	imports := regexp.MustCompile(`(?:from\s+|import\s*\(\s*)['"]\./([^'"]+)['"]`)
	files, e := fs.Glob(assets, "web/*.js")
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range files {
		b, e := assets.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		for _, match := range imports.FindAllStringSubmatch(string(b), -1) {
			r := httptest.NewRequest("GET", app.origin+"/assets/"+match[1], nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
				t.Fatalf("%s imports unavailable module %s: %d", file, match[1], w.Code)
			}
		}
	}
}

func TestBrowserAssetCachingAcrossReleases(t *testing.T) {
	s, err := NewServer(testStore(t), "https://panel.example")
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	get := func(url, tag string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, s.origin+url, nil)
		if tag != "" {
			r.Header.Set("If-None-Match", tag)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	page := get("/setting", "")
	if page.Code != 200 || page.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page.Body.String(), panelAssets.base()+"/app.js") {
		t.Fatal("management page should be fresh and reference the current bundle")
	}
	for _, feature := range []string{"input", "output", "datacenter", "egress", "setting"} {
		page := get("/"+feature, "").Body.String()
		if strings.Count(page, `rel="modulepreload"`) != 3 {
			t.Fatalf("unexpected module preloads in %s", feature)
		}
		for _, module := range []string{"core", "poll", feature} {
			link := `rel="modulepreload" href="` + panelAssets.base() + "/" + module + `.js"`
			if !strings.Contains(page, link) {
				t.Fatalf("%s did not preload %s", feature, module)
			}
		}
	}
	for name, asset := range panelAssets.files {
		canonical := panelAssets.base() + "/" + name
		w := get(canonical, "")
		if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), asset.data) || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
			t.Fatalf("versioned asset %s: %d", name, w.Code)
		}
		tag := fmt.Sprintf("\"%x\"", sha256.Sum256(w.Body.Bytes()))
		if tag != w.Header().Get("ETag") {
			t.Fatalf("invalid validator for %s", name)
		}
		legacy := get("/assets/"+name, tag)
		if legacy.Code != 304 || legacy.Body.Len() != 0 || legacy.Header().Get("Cache-Control") != "private, no-cache" {
			t.Fatalf("stable URL failed to revalidate %s", name)
		}
	}
	old := get("/assets/"+strings.Repeat("0", 64)+"/core.js", "")
	if old.Code != http.StatusTemporaryRedirect || old.Header().Get("Location") != panelAssets.base()+"/core.js" || old.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("old tab can't resolve current module")
	}
	for _, suffix := range []string{"page.html", "OFL.txt", "missing.js"} {
		w := get(panelAssets.base()+"/"+suffix, "")
		if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unexpected exposure: %s", suffix)
		}
	}
	assets := fstest.MapFS{"web/font.woff2": &fstest.MapFile{Data: []byte("v1")}, "web/app.js": &fstest.MapFile{Data: []byte("import './core.js'")}}
	first := loadAssetBundle(assets)
	if loadAssetBundle(assets).revision != first.revision {
		t.Fatal("unstable bundle fingerprint")
	}
	assets["web/font.woff2"] = &fstest.MapFile{Data: []byte("v2")}
	if loadAssetBundle(assets).revision == first.revision {
		t.Fatal("dependency change did not invalidate the bundle")
	}
}
