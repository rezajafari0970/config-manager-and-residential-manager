package collect

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func BenchmarkSubscriptionExtraction(b *testing.B) {
	var lines strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&lines, "vless://00000000-0000-4000-8000-%012d@192.0.2.1:443?security=tls&type=ws&path=%%2Fservice#fixture-%d\r\n", i, i)
	}
	plain := lines.String() + lines.String()
	for _, tc := range []struct{ name, body string }{{"plain", plain}, {"base64", base64.StdEncoding.EncodeToString([]byte(plain))}} {
		b.Run(tc.name, func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "source")
			if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(tc.body)))
			b.ReportAllocs()
			registry := NewRegistry()
			ctx := context.Background()
			for b.Loop() {
				count := 0
				err := registry.Extract(ctx, path, func(_ context.Context, r io.Reader, kind string) error {
					if kind != "vless" {
						b.Fatal(kind)
					}
					count++
					_, err := io.Copy(io.Discard, r)
					return err
				})
				if err != nil || count != 4000 {
					b.Fatal(count, err)
				}
			}
		})
	}
}
