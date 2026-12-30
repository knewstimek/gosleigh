package pcode

import (
	"github.com/knewstimek/gosleigh/pkg/address"
	"testing"
)

func TestTypeVoteChanges(t *testing.T) {
	fd, _, _, _, _ := makeTestMergeEnv()
	newNode := func(meta metatype) *Varnode {
		vn := fd.vbank.CreateUnique(4)
		vn.SetFlags(VarnodeWritten)
		SetVarnodeType(vn, sharedTypeFactory.GetBase(4, meta, ""))
		return vn
	}
	a, b := newNode(TYPE_INT), newNode(TYPE_UINT)
	h := NewHighVariable("")
	h.AddInstance(a)
	h.AddInstance(b)
	a.SetFlags(VarnodeTypeLock)
	if h.Type() != a.Type() || h.typeRep != a {
		t.Fatal("initial vote")
	}
	a.ClearFlags(VarnodeTypeLock)
	b.SetFlags(VarnodeTypeLock)
	if h.Type() != b.Type() {
		t.Fatal("changed lock")
	}
	b.ClearFlags(VarnodeWritten)
	if h.Type() != a.Type() {
		t.Fatal("free node without readers")
	}
	reader := new(PcodeOp)
	b.AddDescend(reader)
	if h.Type() != b.Type() {
		t.Fatal("new reader")
	}
	SetVarnodeType(b, nil)
	if h.Type() != a.Type() {
		t.Fatal("cleared member type")
	}
	SetVarnodeType(b, sharedTypeFactory.GetBase(4, TYPE_FLOAT, ""))
	if h.Type() != b.Type() {
		t.Fatal("new member type")
	}
	b.EraseDescend(reader)
	if h.Type() != a.Type() {
		t.Fatal("last reader removed")
	}
	c := newNode(TYPE_FLOAT)
	c.SetFlags(VarnodeTypeLock)
	other := NewHighVariable("")
	other.AddInstance(c)
	mergeHighVariables(h, other, nil)
	if h.Type() != c.Type() {
		t.Fatal("merged vote")
	}
	h.removeInstance(c)
	if h.Type() != a.Type() {
		t.Fatal("removed vote")
	}
}

func TestSingleCoverPromotion(t *testing.T) {
	var a, b Cover
	one := a.getOrCreate(4)
	one.SetBegin(inputSentinel)
	one.SetEnd(blockEndSentinel)
	if a.blocks != nil || a.firstBlock() != 4 {
		t.Fatal("allocated a map for one block")
	}
	b.Merge(&a)
	if b.GetCoverBlock(4) == one || b.IntersectByBlock(4, &a) != 2 {
		t.Fatal("copy or intersection")
	}
	a.getOrCreate(1).SetEnd(blockEndSentinel)
	if a.GetCoverBlock(4) != one || a.firstBlock() != 1 || len(a.IntersectList(&b, 2)) != 1 {
		t.Fatal("promotion")
	}
	b.Merge(&a)
	if b.firstBlock() != 1 || a.Intersect(&b) != 2 {
		t.Fatal("map merge")
	}
	a.Clear()
	if a.lookup(4) != nil || a.Intersect(&b) != 0 || b.lookup(4) == nil {
		t.Fatal("clear")
	}
}

func TestMergeLinearExclusions(t *testing.T) {
	fd, bb, _, _, _ := makeTestMergeEnv()
	var group []*HighVariable
	for _, flag := range []uint32{VarnodeInput, VarnodePersist, VarnodeAddrTied} {
		op := fd.NewOp(1, address.Address{})
		fd.OpSetOpcode(op, CPUI_COPY)
		vn := fd.NewUniqueOut(4, op)
		fd.OpSetInput(op, fd.NewConstant(4, 1), 0)
		op.SetParent(bb)
		bb.AddOp(op)
		vn.SetFlags(flag | VarnodeInsert)
		h := NewHighVariable("")
		h.AddInstance(vn)
		group = append(group, h)
	}
	NewMerge(fd).mergeLinear(group)
	for _, h := range group {
		if h.NumInstances() != 1 {
			t.Fatal("ineligible variable merged")
		}
	}
}
