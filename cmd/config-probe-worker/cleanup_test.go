package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/probe"
	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestExecuteRequiresExactSuccessfulCleanup(t *testing.T) {
	const helperSource = `import json,sys,pathlib
here=pathlib.Path(__file__).parent
if '--cleanup-slot' in sys.argv:
    (here/'swept').write_text(sys.argv[sys.argv.index('--cleanup-run')+1])
    sys.exit(0)
scope='crw'+sys.argv[sys.argv.index('--run-id')+1]+format(8192+int(sys.argv[sys.argv.index('--slot')+1]),'x')
challenge=json.load(sys.stdin)["cleanup_challenge"]
mode=(here/'mode').read_text()
if mode=='malformed':
    print('invalid')
else:
    reply={'code':'verified','cleanup_receipt':challenge+':'+scope}
    if mode=='legacy':del reply['cleanup_receipt']
    if mode=='wrong scope':reply['cleanup_receipt']=challenge+':'+scope[:-1]+'0'
    if mode=='replay':reply['cleanup_receipt']='previous:'+scope
    if mode=='unconfirmed':reply['cleanup_receipt']=None
    print(json.dumps(reply))
if mode=='process failure':sys.exit(1)
`
	for _, mode := range []string{"confirmed", "legacy", "wrong scope", "replay", "unconfirmed", "malformed", "process failure"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			helper := filepath.Join(dir, "fixture.py")
			if e := os.WriteFile(helper, []byte(helperSource), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(dir, "mode"), []byte(mode), 0600); e != nil {
				t.Fatal(e)
			}
			var completed probe.Result
			c := client{prepare: func([]byte) probe.Plan { return probe.Plan{Candidates: []probe.Candidate{{Rule: "test"}}} }, http: &http.Client{Transport: testTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/complete" {
					t.Fatalf("unexpected request %q", r.URL.Path)
				}
				if e := json.NewDecoder(r.Body).Decode(&completed); e != nil {
					t.Fatal(e)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("true"))}, nil
			})}}
			raw := []byte("fixture")
			j := probe.Job{Raw: raw, Hash: repair.Digest(raw), Token: "lease"}
			execute(t.Context(), c, helper, "unused", 17, j, time.Now())
			swept, e := os.ReadFile(filepath.Join(dir, "swept"))
			if mode == "confirmed" {
				if !os.IsNotExist(e) {
					t.Fatalf("unexpected sweep: %v", e)
				}
			} else if e != nil || string(swept) != repair.Digest([]byte(j.Token))[:6] {
				t.Fatalf("missing scoped sweep: %q, %v", swept, e)
			}
			want := "verified"
			if mode == "malformed" || mode == "process failure" {
				want = "probe_infrastructure_error"
			}
			if completed.Code != want {
				t.Fatalf("completion code %q, want %q", completed.Code, want)
			}
		})
	}
}
