package pcode

import "testing"

func TestOutputCreationIndex(t *testing.T) {
	fd, b, _, _, _ := makeTestMergeEnv()
	call := func() *PcodeOp {
		op := fd.NewOp(1, fd.BaseAddr())
		fd.OpSetOpcode(op, CPUI_CALL)
		fd.OpInsertEnd(op, b)
		return op
	}
	a, c := call(), call()
	first := fd.NewIndirectCreation(a, fd.BaseAddr(), 4, true)
	other := fd.NewIndirectCreation(c, fd.BaseAddr(), 4, true)
	second := fd.NewIndirectCreation(a, fd.BaseAddr(), 4, true)
	got := outputCreations(fd)
	if len(got) != 2 || len(got[a]) != 2 || len(got[c]) != 1 || got[a][0] != first || got[a][1] != second || got[c][0] != other {
		t.Fatal("lost trial cause or sequence order")
	}
}

func TestCallWithinMatchesContainment(t *testing.T) {
	fd, b, _, _, _ := makeTestMergeEnv()
	var ops []*PcodeOp
	for range 7 {
		op := fd.NewOp(1, fd.BaseAddr())
		fd.OpSetOpcode(op, CPUI_CALL)
		fd.OpInsertEnd(op, b)
		ops = append(ops, op)
	}
	ends := append([]*PcodeOp{nil, inputSentinel, blockEndSentinel}, ops...)
	for _, lo := range ends {
		for _, hi := range ends {
			cb := &CoverBlock{start: lo, stop: hi}
			for mask := 0; mask < 1<<len(ops); mask++ {
				var pos []uint64
				want := false
				for i, op := range ops {
					if mask&(1<<i) == 0 {
						continue
					}
					pos = append(pos, getOpUIndex(op))
					want = want || cb.Contain(op) && cb.Boundary(op) == 0
				}
				if callWithin(pos, cb) != want {
					t.Fatalf("%d..%d calls %v", getOpUIndex(lo), getOpUIndex(hi), pos)
				}
			}
		}
	}
}
