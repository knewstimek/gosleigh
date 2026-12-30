package decomp_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/knewstimek/gosleigh/pkg/decomp"
	"github.com/knewstimek/gosleigh/pkg/pcode"
)

func TestFlowByteDomain(t *testing.T) {
	const entry = 0x140001000
	for _, tc := range []struct {
		name, op string
		code     []byte
		eval     func(byte) byte
		want     bool
	}{
		{"mask", "INT_AND", []byte{0x24, 0x55}, func(x byte) byte { return x & 0x55 }, true},
		{"set", "INT_OR", []byte{0xc, 0xa0}, func(x byte) byte { return x | 0xa0 }, true},
		{"add", "INT_ADD", []byte{0x24, 15, 4, 3}, func(x byte) byte { return (x & 15) + 3 }, true},
		{"wrap", "INT_ADD", []byte{0x24, 15, 4, 250}, func(x byte) byte { return (x & 15) + 250 }, false},
		{"left", "INT_LEFT", []byte{0xc0, 0xe0, 3}, func(x byte) byte { return x << 3 }, true},
		{"right", "INT_RIGHT", []byte{0xc0, 0xe8, 3}, func(x byte) byte { return x >> 3 }, true},
		{"signed", "INT_SRIGHT", []byte{0xc0, 0xf8, 3}, func(x byte) byte { return byte(int8(x) >> 3) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := make([]byte, 32)
			code[copy(code, tc.code)] = 0xc3
			p := load(t, 64, code, entry)
			fn := decomp.Function{Entry: entry}
			session, err := p.PrepareFlow(fn)
			if err != nil {
				t.Fatal(err)
			}
			r, err := session.Inspect(decomp.Query{View: "dataflow", Opcode: tc.op})
			if err != nil {
				t.Fatal(err)
			}
			var out string
			for _, o := range r.Operations {
				if strings.HasPrefix(o.Output, "AL:1#") {
					out = o.Output
				}
			}
			if out == "" {
				t.Fatalf("missing byte result: %+v", r.Operations)
			}
			id := out[strings.LastIndexByte(out, '#'):]
			for _, kind := range []string{"def ", "uses ", "origin ", "def "} {
				q := decomp.Query{View: "dataflow", Flow: kind + id}
				got, e := session.Inspect(q)
				fresh, f := p.Inspect(fn, q)
				if e != nil || f != nil || !reflect.DeepEqual(got, fresh) {
					t.Fatalf("%s %v %v: cached result differs", kind, e, f)
				}
				if kind != "def " {
					continue
				}
				b := got.Operations[0].Flow.Bounds
				if b == nil {
					if tc.want {
						t.Fatalf("missing bound for %s", got.Operations[0].Flow.Expression)
					}
					continue
				}
				if b.Bits != 8 || b.Step < 1 || b.KnownZero != 255&^b.NZMask {
					t.Fatal(b)
				}
				for i := 0; i < 256; i++ {
					y := uint64(tc.eval(byte(i)))
					if y&b.KnownZero != 0 || y < b.Min || y > b.Max || (y-b.Min)%uint64(b.Step) != 0 {
						t.Fatalf("x=%d gives %d outside %+v", i, y, b)
					}
				}
			}
		})
	}
}

func TestFlowLinksAccuracy(t *testing.T) {
	const entry = 0x140001000
	code := make([]byte, 48)
	copy(code, []byte{0x48, 0x83, 0xec, 0x28, 0xb9, 7, 0, 0, 0, 0xba, 9, 0, 0, 0, 0xe8, 13, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3})
	copy(code[32:], []byte{0x8d, 4, 0x11, 0xc3})
	u := pcode.ResolveHostType(&pcode.HostTypeDesc{Name: "uint", Meta: "uint", Size: 4})
	host := hostProto{entry: entry + 32, hf: pcode.HostFunction{Name: "sum", ExtraPop: pcode.ExtrapopUnknown, InputLocked: true, OutputLocked: true, Params: []pcode.HostParam{{Name: "a", Type: u, Size: 4}, {Name: "b", Type: u, Size: 4}}, Output: &pcode.HostParam{Type: u, Size: 4}}}
	q := decomp.Query{View: "dataflow", Flow: "links"}
	p := load(t, 64, code, entry)
	r, e := p.Inspect(decomp.Function{Entry: entry, Host: host}, q)
	if e != nil || len(r.Operations) != 2 {
		t.Fatalf("%v %+v", e, r)
	}
	call := r.Operations[0].Flow.Link
	if !reflect.DeepEqual(call.Arguments, []string{"0x7:4", "0x9:4"}) || len(call.Returns) != 1 || !strings.HasPrefix(call.Returns[0], "EAX:4") {
		t.Fatalf("%+v", call)
	}
	host.hf.NoReturn = true
	r, e = p.Inspect(decomp.Function{Entry: entry, Host: host}, q)
	if e != nil || len(r.Operations) != 1 || r.Operations[0].Opcode != "CALL" || !r.Operations[0].Flow.Link.NoReturn || len(r.Operations[0].Flow.Link.Returns) != 0 {
		t.Fatalf("no return: %v %+v", e, r)
	}
	r, e = p.Inspect(decomp.Function{Entry: entry, Host: host}, decomp.Query{View: "summary"})
	if e != nil || r.Summary.Returns != 0 {
		t.Fatalf("artificial halt counted: %v %+v", e, r)
	}
}
