package panel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestVaultReferenceReadKeepsUncommittedWriterFence(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id, err := s.Save(ctx, "", 0, testSource())
	if err != nil {
		t.Fatal(err)
	}
	committed := strings.Repeat("a", 64)
	pending := strings.Repeat("b", 64)
	_, err = s.db.Exec("INSERT INTO responses(source_id,hash,size,created,expires) VALUES(?,?,1,0,?)", id, committed, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err = tx.Exec("UPDATE responses SET hash=? WHERE source_id=?", pending, id); err != nil {
		t.Fatal(err)
	}
	// A currently referenced blob can be kept without blocking a publisher.
	limited, cancel := context.WithTimeout(ctx, time.Second)
	used, err := s.Referenced(limited, committed)
	cancel()
	if !used || err != nil {
		t.Fatalf("committed reference waited for the writer: %t %v", used, err)
	}
	// The WAL reader sees no such hash yet, but the outstanding writer owns
	// its definitive decision. A timeout must never authorize unlinking it.
	limited, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
	used, err = s.Referenced(limited, pending)
	cancel()
	if used || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected result for uncommitted reference: %t %v", used, err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if used, err = s.Referenced(ctx, pending); !used || err != nil {
		t.Fatalf("missed committed replacement: %t %v", used, err)
	}
	if used, err = s.Referenced(ctx, committed); used || err != nil {
		t.Fatalf("obsolete reference: %t %v", used, err)
	}
}
