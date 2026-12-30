package pcode

import (
	"testing"

	"github.com/knewstimek/gosleigh/pkg/address"
)

func TestPoolCursorAfterRemoval(t *testing.T) {
	fd, _, _, _, _ := makeTestMergeEnv()
	bank := fd.GetPcodeOpBank()
	first := bank.Create(0, address.Address{})
	second := bank.Create(0, address.Address{})
	pool := NewActionPool(0, "test")
	pool.beginTraversal(fd)
	bank.Destroy(first)
	pool.syncCurrentOp(fd, false)
	if pool.currentOp != second {
		t.Fatal("successor skipped")
	}
	pool.currentSeq = second.Seq()
	bank.CreateWithSeq(0, second.Seq())
	pool.syncCurrentOp(fd, false)
	if pool.currentOp != nil {
		t.Fatal("revisited equal key")
	}
}

func TestSharedAliasOffset(t *testing.T) {
	fd, _, _, _, _ := makeTestMergeEnv()
	base := fd.NewConstant(1, 0xff)
	add := func(a, b *Varnode) *Varnode {
		op := fd.NewOp(2, address.Address{})
		fd.OpSetOpcode(op, CPUI_INT_ADD)
		out := fd.NewUniqueOut(1, op)
		fd.OpSetInput(op, a, 0)
		fd.OpSetInput(op, b, 1)
		return out
	}
	shared := add(base, fd.NewConstant(1, 2))
	top := add(shared, shared)
	offsets := make(aliasOffsets)
	if offsets.gather(top) != 2 || offsets[shared] != 1 {
		t.Fatal("shared sum or width")
	}
	fd.OpSetInput(shared.Def(), fd.NewConstant(1, 3), 1)
	if make(aliasOffsets).gather(top) != 4 {
		t.Fatal("stale offset")
	}
}

func TestBlockCountWithoutSnapshot(t *testing.T) {
	a, b := NewBlockBasic(), NewBlockBasic()
	view := &BlockBasic{srcDelegate: a}
	x, y := new(PcodeOp), new(PcodeOp)
	view.AddOp(x)
	view.InsertOpBefore(y, x)
	if a.EmptyOp() || view.NumOps() != 2 || a.opsValid {
		t.Fatal("count materialized the block")
	}
	old := view.opSlice()
	b.AddOp(y)
	if a.NumOps() != 1 || b.NumOps() != 1 || view.FirstOp() != x || old[0] != y || old[1] != x {
		t.Fatal("move changed snapshot or count")
	}
	view.RemoveOp(x)
	if !view.EmptyOp() || a.NumOps() != 0 {
		t.Fatal("remove")
	}
}

func TestMappedRangeChanges(t *testing.T) {
	sp := &address.Space{AddrSize: 4, WordSize: 1}
	pm := &ProtoModel{StackSpace: sp, LocalRanges: [][2]uint64{{100, 199}}, StackParamRanges: [][2]uint64{{0, 15}}}
	sl := NewScopeLocal(pm)
	sl.SetSpaceID(sp)
	if !sl.inScopeRange(120, 4) || rangeListInRange(sl.mapRanges(), 0, 1) {
		t.Fatal("initial ranges")
	}
	sl.MarkNotMapped(sp, 121, 2, false)
	if sl.inScopeRange(120, 4) || sl.longestFit(120, 4) != 1 || !sl.inScopeRange(123, 1) {
		t.Fatal("hole")
	}
	pm.LocalRanges[0][1] = 130
	if sl.inScopeRange(160, 1) {
		t.Fatal("model change")
	}
}

func TestHighGlobalLookupChanges(t *testing.T) {
	fd := &Funcdata{globalScope: NewGlobalScope()}
	gs := fd.globalScope
	sp := &address.Space{AddrSize: 4}
	makeVN := func(off uint64) *Varnode { return NewVarnode(4, address.Address{Space: sp, Offset: off}) }
	a, b, c := makeVN(1), makeVN(2), makeVN(3)
	h := NewHighVariable("")
	h.AddInstance(b)
	h.AddInstance(c)
	x, y := new(SymbolEntry), new(SymbolEntry)
	gs.Attach(a, x)
	if fd.globalEntryOf(c) != nil {
		t.Fatal("unexpected global")
	}
	gs.Attach(b, y)
	if fd.globalEntryOf(c) != y {
		t.Fatal("cached miss after attach")
	}
	other := NewHighVariable("")
	other.AddInstance(a)
	mergeHighVariables(h, other, nil)
	if fd.globalEntryOf(c) != x {
		t.Fatal("merge order")
	}
	h.removeInstance(a)
	if fd.globalEntryOf(c) != y {
		t.Fatal("removed member")
	}
	gs.Attach(c, x)
	if fd.globalEntryOf(c) != x {
		t.Fatal("direct mapping must win")
	}
}

func TestMergeCoverChanges(t *testing.T) {
	fd, bb, _, _, _ := makeTestMergeEnv()
	m := NewMerge(fd)
	vn := fd.GetVarnodeBank().CreateUnique(4)
	h := NewHighVariable("")
	h.AddInstance(vn)
	m.mergeTest(h, nil)
	old := h.cover
	m.mergeTest(h, nil)
	if old == nil || h.cover != old {
		t.Fatal("clean cover rebuilt")
	}
	def := new(PcodeOp)
	def.SetParent(bb)
	vn.SetDef(def)
	if h.cover != nil {
		t.Fatal("definition change")
	}
	m.mergeTest(h, nil)
	if h.cover.lookup(bb.Index()) == nil {
		t.Fatal("missing defining block")
	}
	vn.AddDescend(new(PcodeOp))
	if h.cover != nil {
		t.Fatal("use change")
	}
}
