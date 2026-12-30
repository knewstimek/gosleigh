package decomp_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/knewstimek/gosleigh/pkg/decomp"
	"github.com/knewstimek/gosleigh/pkg/pcode"
)

func TestFlowSelectionOrder(t *testing.T) {
	const entry = 0x140001000
	code := []byte{0x85, 0xc9, 0x74, 4, 0x8d, 0x41, 1, 0xc3, 0x31, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc}
	p := load(t, 64, code, entry)
	fn := decomp.Function{Entry: entry}
	session, e := p.PrepareFlow(fn)
	if e != nil {
		t.Fatal(e)
	}
	all, e := session.Inspect(decomp.Query{View: "dataflow"})
	if e != nil {
		t.Fatal(e)
	}
	checked := 0
	for _, o := range all.Operations {
		i := strings.LastIndexByte(o.Output, '#')
		if i < 0 {
			continue
		}
		var expected []decomp.Operation
		for _, other := range all.Operations {
			for _, input := range other.Inputs {
				if input == o.Output {
					expected = append(expected, other)
					break
				}
			}
		}
		if len(expected) < 2 {
			continue
		}
		for offset, want := range expected {
			got, e := session.Inspect(decomp.Query{View: "dataflow", Flow: "uses " + o.Output[i:], Offset: offset, Limit: 1})
			if e != nil || got.Total != len(expected) || len(got.Operations) != 1 || !reflect.DeepEqual(got.Operations[0], want) {
				t.Fatalf("page %d of %s: %v %+v", offset, o.Output, e, got)
			}
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("missing shared inputs")
	}
	if got, err := session.Inspect(decomp.Query{View: "dataflow", Flow: "uses #4294967295"}); err != nil || got.Total != 0 {
		t.Fatal("invalid SSA selection")
	}
	if _, e := session.Inspect(decomp.Query{View: "dataflow", Flow: "links"}); e == nil {
		t.Fatal("accepted links on initial SSA")
	}
}

func TestCAndFlowReturns(t *testing.T) {
	const entry = 0x401000
	for _, bits := range []int{32, 64} {
		for _, n := range []byte{3, 7, 9} {
			code := make([]byte, 24)
			copy(code, []byte{0xb8, n, 0, 0, 0, 0xc3})
			p := load(t, bits, code, entry)
			u := pcode.ResolveHostType(&pcode.HostTypeDesc{Name: "uint", Meta: "uint", Size: 4})
			fn := decomp.Function{Entry: entry, Host: hostProto{entry: entry, hf: pcode.HostFunction{Name: "constant", ExtraPop: pcode.ExtrapopUnknown, InputLocked: true, OutputLocked: true, Output: &pcode.HostParam{Type: u, Size: 4}}}}
			c, e := p.Decompile(fn)
			if e != nil || !strings.Contains(c.C, fmt.Sprintf("return %d", n)) {
				t.Fatalf("C %d: %v %+v", bits, e, c)
			}
			s, e := p.PrepareLinks(fn)
			if e != nil {
				t.Fatal(e)
			}
			for _, opcode := range []string{"", "RETURN"} {
				r, e := s.Inspect(decomp.Query{View: "dataflow", Flow: "links", Opcode: opcode})
				if e != nil || r.Total != 1 {
					t.Fatalf("links %d: %v %+v", bits, e, r)
				}
				want := fmt.Sprintf("0x%x:4", n)
				got := r.Operations[0].Flow.Link.Returns
				if len(got) != 1 || got[0] != want {
					t.Fatalf("%d: C %s, links %v", bits, c.C, got)
				}
				got[0] = "changed"
			}
			raw, e := p.Inspect(fn, decomp.Query{View: "dataflow"})
			if e != nil {
				t.Fatal(e)
			}
			found := false
			for _, op := range raw.Operations {
				if (strings.HasPrefix(op.Output, "EAX:4#") || strings.HasPrefix(op.Output, "RAX:8#")) && op.Flow.Bounds != nil && op.Flow.Bounds.Min == uint64(n) && op.Flow.Bounds.Max == uint64(n) {
					found = true
				}
			}
			if !found {
				t.Fatalf("SSA %d: %+v", bits, raw.Operations)
			}
		}
	}
}
