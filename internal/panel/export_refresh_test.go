package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/rezajafari0970/config-manager-and-residential-manager/internal/repair"
)

func TestPreparedExportRefreshesRevokedSnapshotBeforePublishing(t *testing.T) {
	for _, raw := range []bool{false, true} {
		t.Run(map[bool]string{false: "template", true: "raw"}[raw], func(t *testing.T) { testExportRefresh(t, raw) })
	}
}

func testExportRefresh(t *testing.T, raw bool) {
	// Pin the country of the synthetic exit recorded by classifyFixture.
	testExportGeo(t, map[string]string{"5.9.1.2": "DE"})
	s := testStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	source, _ := newExportSource(t, s, "refresh", sourceURI(751), sourceURI(752))
	classifyFixture(t, s)
	rows, err := s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "", "")
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	app, _ := NewServer(s, "http://127.0.0.1:18191")
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "UPDATE conversion_results SET valid_until=0 WHERE hash=?", rows[0].Hash); err != nil {
		t.Fatal(err)
	}
	// The WAL reader sees two healthy inputs; the serialized writer prevents
	// final admission until the revocation commits. No timing-only body hook.
	waits := s.db.Stats().WaitCount
	rr := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		request := httptest.NewRequest("GET", "/api/prepared/export?source="+source, nil).WithContext(ctx)
		if raw {
			request.SetPathValue("file", "raw.txt")
			app.networkRaw(rr, request, "cdn", "none")
		} else {
			app.preparedExport(rr, request)
		}
	}()
	for s.db.Stats().WaitCount == waits && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("export did not reach final admission")
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("snapshot refresh stalled")
	}
	if rr.Code != 200 || rr.Header().Get("X-Config-Count") != "1" {
		t.Fatal(rr.Code, rr.Header())
	}
	if raw {
		body, e := s.vault.Open(rows[1].Hash)
		if e != nil {
			t.Fatal(e)
		}
		want, e := io.ReadAll(body)
		body.Close()
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(rr.Body.Bytes(), append(expectedCountryExport(t, want, "🇩🇪 Germany"), '\n')) {
			t.Fatal("revoked raw published")
		}
		return
	}
	body, e := s.vault.Open(rows[1].Candidate)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(body)
	body.Close()
	if e != nil {
		t.Fatal(e)
	}
	var profiles []json.RawMessage
	if json.Unmarshal(rr.Body.Bytes(), &profiles) != nil || len(profiles) != 1 || !bytes.Equal(profiles[0], expectedCountryExport(t, b, "🇩🇪 Germany")) {
		t.Fatal("revoked or partial template published")
	}
}

func TestPreparedExportRechecksSelectedIdentities(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	source, _ := newExportSource(t, s, "subset", sourceURI(771), sourceURI(772), sourceURI(773))
	classifyFixture(t, s)
	all, err := s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "cdn", "none")
	if err != nil || len(all) != 3 {
		t.Fatalf("initial eligible rows = %d, err = %v", len(all), err)
	}

	// A batched recheck must preserve canonical order and must handle
	// simultaneous revocation of one captured entry without adding arrivals.
	ids := []string{all[2].ID, all[0].ID}
	selected, err := s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "cdn", "none", ids...)
	if err != nil || len(selected) != 2 || selected[0] != all[0] || selected[1] != all[2] {
		t.Fatalf("unexpected subset %v, err = %v", selected, err)
	}
	if _, err = s.db.Exec("UPDATE network_classifications SET expires=0 WHERE raw_hash=?", all[0].Hash); err != nil {
		t.Fatal(err)
	}
	selected, err = s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "cdn", "none", ids...)
	if err != nil || len(selected) != 1 || selected[0] != all[2] {
		t.Fatalf("revoked membership still eligible or unselected ID returned: %v, err = %v", selected, err)
	}
}

func TestSmallExportScopeMatchesGlobalAliasAndIdentityExclusions(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	source, _ := newExportSource(t, s, "alias-guards", sourceURI(781), sourceURI(782), sourceURI(783))
	all, err := s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "", "")
	if err != nil || len(all) != 3 {
		t.Fatalf("initial eligible rows = %d, err = %v", len(all), err)
	}
	ids := []string{all[2].ID, all[0].ID, all[1].ID}
	historical := repair.Digest([]byte("withdrawn alias fixture"))
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO egress_jobs(hash,kind,size,first_seen,last_seen) VALUES(?,'vless',1,1,1)", historical)
	exec("INSERT INTO egress_owners(hash,identity,source) VALUES(?,?,?)", historical, all[0].ID, source)
	exec("INSERT INTO egress_retirements(hash,reason,hits,at) VALUES(?,'fixture',1,1)", historical)
	exec("INSERT INTO config_controls(id,action,expires,created) VALUES(?,'disabled',9999999999999,1)", all[1].ID)
	global, err := s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "", "")
	if err != nil || len(global) != 1 || global[0] != all[2] {
		t.Fatalf("global result = %v, err = %v", global, err)
	}
	scoped, err := s.scopedPreparedEntries(ctx, s.reader(), source, "xray", "", "", ids...)
	if err != nil || !slices.Equal(scoped, global) {
		t.Fatalf("scoped result = %v; global = %v; err = %v", scoped, global, err)
	}
}
