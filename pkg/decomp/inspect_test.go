package decomp_test

import (
	"errors"
	"github.com/knewstimek/gosleigh/pkg/bridge"
	"github.com/knewstimek/gosleigh/pkg/decomp"
	"testing"
)

func TestInspectCallAndMemory(t *testing.T) {
	const entry = 0x140001000
	code := []byte{0x8b, 0x01, 0x89, 0x02, 0xe8, 0x07, 0, 0, 0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xc3}
	prog := load(t, 64, code, entry)
	out, err := prog.Inspect(decomp.Function{Entry: entry}, decomp.Query{View: "summary"})
	if err != nil {
		t.Fatal(err)
	}
	s := out.Summary
	if s.Calls != 1 || s.IndirectCalls != 0 || s.Stores < 1 || s.Loads < 1 || len(s.DirectTargets) != 1 || s.DirectTargets[0] != entry+16 {
		t.Fatalf("summary %+v", s)
	}
}

func TestInspectViews(t *testing.T) {
	const entry = 0x140001000
	prog := load(t, 64, []byte{0x85, 0xc9, 0x74, 4, 0x8d, 0x41, 1, 0xc3, 0x31, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc}, entry)
	fn := decomp.Function{Entry: entry}
	query := func(q decomp.Query) *decomp.Inspection {
		t.Helper()
		r, e := prog.Inspect(fn, q)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	summary := query(decomp.Query{View: "summary"}).Summary
	if summary.Instructions != 6 || summary.Blocks != 3 || summary.Branches != 1 || summary.Returns != 2 || summary.Edges != 2 {
		t.Fatalf("summary %+v", summary)
	}
	cfg := query(decomp.Query{View: "cfg"})
	if len(cfg.Blocks) != 3 || len(cfg.Blocks[0].Successors) != 2 || cfg.Blocks[0].Start != entry || cfg.Blocks[0].Successors[0] == cfg.Blocks[0].Successors[1] {
		t.Fatalf("blocks %+v", cfg.Blocks)
	}
	for _, view := range []string{"pcode", "dataflow"} {
		q := decomp.Query{View: view, Opcode: "return", Limit: 1}
		a := query(q)
		if len(a.Operations) != 1 || a.Total != 2 || a.Next != 1 {
			t.Fatalf("%s %+v", view, a)
		}
		q.Offset = a.Next
		b := query(q)
		if len(b.Operations) != 1 || b.Next != 0 || a.Operations[0].Address == b.Operations[0].Address {
			t.Fatalf("%s second %+v", view, b)
		}
	}
	flow := query(decomp.Query{View: "dataflow"})
	defs := map[string]bool{}
	for _, o := range flow.Operations {
		if o.Output != "" {
			defs[o.Output] = true
		}
	}
	linked := false
	for _, o := range flow.Operations {
		for _, in := range o.Inputs {
			if defs[in] {
				linked = true
			}
		}
	}
	if !linked {
		t.Fatalf("no value links: %+v", flow.Operations)
	}
	if _, e := prog.Inspect(fn, decomp.Query{View: "bad"}); e == nil {
		t.Fatal("accepted unknown view")
	}
	fn.MaxInstructions = 1
	_, err := prog.Inspect(fn, decomp.Query{View: "summary"})
	if !errors.Is(err, bridge.ErrTooManyInstructions) {
		t.Fatalf("limit %v", err)
	}
}
