package pcode

import (
	"testing"

	"github.com/knewstimek/gosleigh/pkg/address"
)

func TestRemovalOnlyChain(t *testing.T) {
	fd, bb, _, _, _ := makeTestMergeEnv()
	v := fd.NewConstant(4, 1)
	var live *Varnode
	for i := 0; i < 100; i++ {
		op := fd.NewOp(1, address.Address{})
		fd.OpSetOpcode(op, CPUI_COPY)
		fd.OpSetInput(op, v, 0)
		v = fd.NewUniqueOut(4, op)
		fd.OpMarkAlive(op)
		op.SetParent(bb)
		bb.AddOp(op)
		if i == 3 {
			live = v
			v.SetFlags(VarnodeAutoLiveHold)
		}
	}
	p := NewActionPool(ActionRuleRepeatApply, "test")
	r := NewRuleEarlyRemoval("deadcode")
	p.AddRule(r)
	p.Reset(fd)
	p.Perform(fd)
	if bb.NumOps() != 4 || live.Def() == nil || live.Def().IsDead() || r.GetNumApply() != 96 {
		t.Fatalf("ops %d removed %d", bb.NumOps(), r.GetNumApply())
	}
	if !ruleTrace && !ruleTraceOps && r.GetNumTests() > 300 {
		t.Fatal("repeated full passes")
	}
}

func TestRenameIndexBounds(t *testing.T) {
	a, b := &address.Space{AddrSize: 8}, &address.Space{AddrSize: 8}
	idx := indexRenameRanges([]renameRange{
		{address.Address{Space: a, Offset: 7}, 2}, {address.Address{Space: a, Offset: 2}, 10},
		{address.Address{Space: a, Offset: ^uint64(0) - 1}, 4},
	})
	for _, test := range []struct {
		sp   *address.Space
		off  uint64
		want bool
	}{
		{a, 1, false}, {a, 2, true}, {a, 11, true}, {a, 12, false}, {b, 7, false}, {a, ^uint64(0), true},
	} {
		if inRenameRanges(NewVarnode(1, address.Address{Space: test.sp, Offset: test.off}), idx) != test.want {
			t.Fatalf("offset %d", test.off)
		}
	}
}

func TestOverlapIndexMutation(t *testing.T) {
	sp := &address.Space{WordSize: 1, AddrSize: 4}
	sl := NewScopeLocal(&ProtoModel{StackSpace: sp})
	loc := func(i int) address.Address { return address.Address{Space: sp, Offset: uint64(i)} }
	for i := 0; i < scopeRun*2; i++ {
		sl.AddSymbol("item", nil, loc(i*8), 4)
	}
	if sl.FindOverlap(loc(6), 1) != nil {
		t.Fatal("gap")
	}
	first := sl.FindOverlap(loc(3), 10)
	if first == nil || first.First() != 0 {
		t.Fatal("insertion order")
	}
	sl.RemoveSymbol(first.Symbol())
	if got := sl.FindOverlap(loc(3), 10); got == nil || got.First() != 8 {
		t.Fatal("stale after removal")
	}
	last := sl.AddSymbol("new", nil, loc(0), 2)
	if sl.FindOverlap(loc(0), 1) != last {
		t.Fatal("stale after append")
	}
}

func TestBaseAliasReuse(t *testing.T) {
	f := NewTypeFactory()
	core := f.GetBase(4, TYPE_INT, "")
	if core != f.GetBase(4, TYPE_INT, "int") || core == f.GetBase(4, TYPE_INT, "custom") {
		t.Fatal("base spelling")
	}
	if f.GetBase(8, TYPE_UNKNOWN, "unknown") != f.GetBase(8, TYPE_UNKNOWN, "undefined8") {
		t.Fatal("unknown alias")
	}
}

func TestConsumeStateReset(t *testing.T) {
	fd, _, _, _, _ := makeTestMergeEnv()
	vn := fd.GetVarnodeBank().CreateUnique(4)
	c := newConsumeAnalysis()
	c.computeConsumed(fd)
	c.push(0, vn)
	if !vn.consumeSeen || vn.Consumed() != 0 {
		t.Fatal("zero-mask use not recorded")
	}
	c.computeConsumed(fd)
	if vn.consumeSeen || vn.consumeQueued {
		t.Fatal("stale consume state")
	}
}

func TestLocationIteratorIdentity(t *testing.T) {
	fd, _, _, _, _ := makeTestMergeEnv()
	bank := fd.GetVarnodeBank()
	a := &address.Space{Index: 5, Kind: address.SpaceKindProcessor}
	b := &address.Space{Index: 5, Kind: address.SpaceKindProcessor}
	bank.Create(4, address.Address{Space: a, Offset: 4})
	addr := address.Address{Space: b, Offset: 4}
	want := bank.Create(4, addr)
	for _, nodes := range [][]*Varnode{bank.LocExact(addr, 4), bank.BySpace(b)} {
		if len(nodes) != 1 || nodes[0] != want {
			t.Fatal("confused address spaces with equal indices")
		}
	}
}
