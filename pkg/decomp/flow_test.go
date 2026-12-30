package decomp_test

import (
	"strings"
	"testing"

	"github.com/knewstimek/gosleigh/pkg/decomp"
	"github.com/knewstimek/gosleigh/pkg/pcode"
)

func TestFlowFacts(t *testing.T) {
	const entry = 0x140001000
	prog := load(t, 64, []byte{0x8b, 0xc1, 0x83, 0xe0, 15, 0x83, 0xc0, 3, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc}, entry)
	fn := decomp.Function{Entry: entry}
	ask := func(q string, code string) *decomp.Inspection {
		t.Helper()
		v, e := prog.Inspect(fn, decomp.Query{View: "dataflow", Flow: q, Opcode: code})
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	and := ask("", "INT_AND")
	if len(and.Operations) == 0 {
		t.Fatal("missing AND")
	}
	var id string
	for _, op := range and.Operations {
		if b := op.Flow.Bounds; b != nil && b.Bits == 32 && b.NZMask == 15 {
			if b.KnownZero != 0xfffffff0 || b.Max != 15 || !strings.Contains(op.Flow.Expression, "&") {
				t.Fatal(op.Flow)
			}
			id = op.Output[strings.LastIndex(op.Output, "#"):]
			break
		}
	}
	if id == "" {
		t.Fatal("no mask")
	}
	if ask("def "+id, "").Total != 1 || ask("uses "+id, "").Total < 1 || ask("value "+id, "").Total < 2 || ask("origin "+id, "INPUT").Total < 1 {
		t.Fatal("bad slice")
	}
	add := ask("", "INT_ADD").Operations[0].Flow
	if b := add.Bounds; b == nil || b.Min != 3 || b.Max != 18 || strings.Contains(add.Expression, "SUBPIECE") {
		t.Fatalf("add %s %+v", add.Expression, b)
	}
	ret := ask("links", "RETURN").Operations[0].Flow.Link.Returns
	if len(ret) != 1 || !strings.Contains(ret[0], "& 0xf:4") || !strings.Contains(ret[0], "+ 0x3:4") {
		t.Fatal(ret)
	}
	if _, e := prog.Inspect(fn, decomp.Query{View: "dataflow", Flow: "def ?"}); e == nil {
		t.Fatal("bad selector accepted")
	}
}

func TestFlowCall(t *testing.T) {
	const entry = 0x140001000
	code := make([]byte, 48)
	copy(code, []byte{0x48, 0x83, 0xec, 0x28, 0xb9, 7, 0, 0, 0, 0xe8, 18, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3})
	copy(code[32:], []byte{0x8b, 0xc1, 0xc3})
	u := pcode.ResolveHostType(&pcode.HostTypeDesc{Name: "uint", Meta: "uint", Size: 4})
	host := hostProto{entry: entry + 32, hf: pcode.HostFunction{Name: "identity", ExtraPop: pcode.ExtrapopUnknown, InputLocked: true, OutputLocked: true, Params: []pcode.HostParam{{Name: "x", Type: u, Size: 4}}, Output: &pcode.HostParam{Type: u, Size: 4}}}
	r, err := load(t, 64, code, entry).Inspect(decomp.Function{Entry: entry, Host: host}, decomp.Query{View: "dataflow", Flow: "links", Opcode: "CALL"})
	if err != nil || len(r.Operations) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
	l := r.Operations[0].Flow.Link
	if l.Target == nil || *l.Target != entry+32 || l.Name != "identity" || len(l.Arguments) != 1 || l.Arguments[0] != "0x7:4" || len(l.Returns) != 1 {
		t.Fatalf("%+v", l)
	}
}

func TestFlowRange(t *testing.T) {
	const entry = 0x140001000
	code := make([]byte, 16)
	copy(code, []byte{0xf, 0xb6, 0xc1, 0xc3})
	p := load(t, 64, code, entry)
	fn := decomp.Function{Entry: entry}
	r, err := p.Inspect(fn, decomp.Query{View: "dataflow", Opcode: "INT_ZEXT"})
	if err != nil {
		t.Fatal(err)
	}
	out := r.Operations[0].Output
	r, err = p.Inspect(fn, decomp.Query{View: "dataflow", Flow: "def " + out[strings.LastIndex(out, "#"):]})
	if err != nil {
		t.Fatal(err)
	}
	if b := r.Operations[0].Flow.Bounds; b == nil || b.Min != 0 || b.Max != 255 || b.Source != "value_set" {
		t.Fatalf("%+v", b)
	}
}
