package decomp_test

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/knewstimek/gosleigh/pkg/decomp"
)

func BenchmarkLargeFlow(b *testing.B) {
	const entry = 0x140001000
	code := bytes.Repeat([]byte{0x83, 0xc0, 1}, 4096)
	code = append(code, 0xc3)
	code = append(code, make([]byte, 16)...)
	p := load(b, 64, code, entry)
	fn := decomp.Function{Entry: entry}
	first := decomp.Query{View: "dataflow", Opcode: "INT_ADD", Offset: 2048, Limit: 1}
	r, err := p.Inspect(fn, first)
	if err != nil || r.Total < 4096 {
		b.Fatalf("build: %v %+v", err, r)
	}
	out := r.Operations[0].Output
	id := out[strings.LastIndexByte(out, '#'):]
	queries := []decomp.Query{first, {View: "dataflow", Flow: "def " + id}, {View: "dataflow", Flow: "uses " + id}, {View: "dataflow", Flow: "origin " + id, Limit: 8}}
	for _, name := range []string{"independent", "session"} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			var last *decomp.FlowSession
			var start, end runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&start)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				last = nil
				var err error
				if name == "session" {
					last, err = p.PrepareFlow(fn)
					if err != nil {
						b.Fatal(err)
					}
				}
				for _, q := range queries {
					var got *decomp.Inspection
					if last != nil {
						got, err = last.Inspect(q)
					} else {
						got, err = p.Inspect(fn, q)
					}
					if err != nil || got.Total == 0 {
						b.Fatalf("%v: %v", q, err)
					}
				}
			}
			b.StopTimer()
			runtime.GC()
			runtime.ReadMemStats(&end)
			runtime.KeepAlive(last)
			runtime.KeepAlive(p)
			b.ReportMetric(float64(int64(end.HeapAlloc)-int64(start.HeapAlloc))/1048576, "MiB-retained")
		})
	}
}
