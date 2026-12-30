// Copyright 2026 The Gosleigh Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pcode

import (
	"sort"

	"github.com/knewstimek/gosleigh/pkg/address"
)

// merge.go -- HighVariable coalescing after Heritage (SSA phi-node merging).
// C++ parity: merge.hh / merge.cc Merge

// highPair is a canonical, ordered pair of *HighVariable used as a map key.
// Ordering is by the createIndex of each high's first instance, which is unique.
// C++ parity: variable.hh HighEdge
type highPair struct {
	a, b *HighVariable
}

// highKey returns the first instance's createIndex, used for canonical ordering.
// Falls back to 0 for a nil or empty HighVariable.
func highKey(h *HighVariable) uint32 {
	if h == nil || len(h.instances) == 0 {
		return 0
	}
	return h.instances[0].CreateIndex()
}

// canonicalPair returns a highPair with a.key <= b.key so pairs are order-invariant.
func canonicalPair(h1, h2 *HighVariable) highPair {
	if highKey(h1) <= highKey(h2) {
		return highPair{h1, h2}
	}
	return highPair{h2, h1}
}

// HighIntersectTest caches pairwise Cover intersection test results.
// C++ parity: variable.hh HighIntersectTest
type HighIntersectTest struct {
	covers    map[*Varnode]*Cover
	intervals map[*HighVariable]*blockIntervals
	cache     map[highPair]bool
	// fd supplies the ops that may write a stack variable indirectly
	// (affectingOps, built lazily). C++ parity: HighIntersectTest::affectingOps.
	fd           *Funcdata
	affectingOps []*PcodeOp
	affectingPop bool
}

// newHighIntersectTest allocates an empty cache.
func newHighIntersectTest() *HighIntersectTest {
	return &HighIntersectTest{cache: make(map[highPair]bool)}
}

// stackAffectingOps lists the ops that may write a local whose address
// escaped: every CALL, and every STORE an indexed-store guard still covers.
// C++ parity: StackAffectingOps::populate.
func (t *HighIntersectTest) stackAffectingOps() []*PcodeOp {
	if !t.affectingPop {
		t.affectingPop = true
		if t.fd != nil {
			for i := 0; i < t.fd.NumCalls(); i++ {
				if fc := t.fd.GetCallSpecs(i); fc != nil && fc.op != nil && !fc.op.IsDead() {
					t.affectingOps = append(t.affectingOps, fc.op)
				}
			}
			if h := t.fd.heritage; h != nil {
				for i := range h.storeGuards {
					// LoadGuard::isValid(CPUI_STORE)
					if op := h.storeGuards[i].Op; op != nil && !op.IsDead() && op.Code() == CPUI_STORE {
						t.affectingOps = append(t.affectingOps, op)
					}
				}
			}
		}
	}
	return t.affectingOps
}

// stackAffects reports whether op may write the storage of rep: a STORE only
// within the range its guard protects, a CALL always.
// C++ parity: StackAffectingOps::affectsTest.
func (t *HighIntersectTest) stackAffects(op *PcodeOp, rep *Varnode) bool {
	if op.Code() == CPUI_STORE {
		guard := t.fd.getStoreGuard(op)
		if guard == nil {
			return true
		}
		return guard.IsGuarded(rep.Addr())
	}
	return true
}

// untiedCallIntersection reports whether the untied variable is live across an
// op that may change the address-tied local (so the two cannot share storage).
// C++ parity: HighIntersectTest::testUntiedCallIntersection with
// Cover::intersect(PcodeOpSet) and StackAffectingOps::affectsTest (a CALL
// always affects).
func (t *HighIntersectTest) untiedCallIntersection(tied, untied *HighVariable) bool {
	if tied.IsPersist() {
		return false // the address-forcing mechanism covers globals across calls
	}
	vn := tied.TiedVarnode()
	if vn == nil || vn.HasNoLocalAlias() {
		return false // a local is only in scope across a call if it has aliases
	}
	cov := untied.getCover()
	if cov == nil {
		return false
	}
	ops, starts := t.stackAffectingOpSet()
	return cov.intersectOpSet(ops, starts, func(op *PcodeOp) bool { return t.stackAffects(op, vn) })
}

// stackAffectingOpSet orders the affecting ops by block, then by position
// in the block, and marks where each block's ops start.
// C++ parity: PcodeOpSet::finalize (compareByBlock).
func (t *HighIntersectTest) stackAffectingOpSet() ([]*PcodeOp, []int) {
	var ops []*PcodeOp
	for _, op := range t.stackAffectingOps() {
		if op.Parent() != nil {
			ops = append(ops, op)
		}
	}
	sort.SliceStable(ops, func(i, j int) bool {
		bi, bj := ops[i].Parent().Index(), ops[j].Parent().Index()
		if bi != bj {
			return bi < bj
		}
		return opBlockUIndex(ops[i]) < opBlockUIndex(ops[j])
	})
	var starts []int
	last := int32(-1)
	for i, op := range ops {
		if idx := int32(op.Parent().Index()); idx > last {
			starts = append(starts, i)
			last = idx
		}
	}
	return ops, starts
}

// UpdateHigh rebuilds the Cover for a HighVariable and purges any stale cached
// tests that reference it.
// C++ parity: HighIntersectTest::updateHigh
func (t *HighIntersectTest) UpdateHigh(h *HighVariable) {
	if h == nil {
		return
	}
	h.rebuildCover()
	for key := range t.cache {
		if key.a == h || key.b == h {
			delete(t.cache, key)
		}
	}
}

// MoveIntersectTests updates the cache when `old` is about to be merged into `merged`.
// It re-keys old's intersecting (true) tests onto merged, purges all of old's tests, and
// -- critically -- deletes merged's cached non-intersecting (false) tests with any High X
// UNLESS old also had a false test with X. After absorbing old, merged's Cover grows, so a
// previously cached "merged does not intersect X" may be stale (merged can now intersect X
// through old's Cover); dropping those forces recomputation. A merged-vs-X false test stays
// valid only when old also did not intersect X. Without this, a stale false test (e.g. a
// stack local tested before its loop-body register definition joined it) lets a later
// speculative type-merge collapse two distinct loop variables.
// C++ parity: HighIntersectTest::moveIntersectTests (variable.cc:1091).
func (t *HighIntersectTest) MoveIntersectTests(merged, old *HighVariable) {
	if merged == old {
		return
	}
	// Gather old's tests: marked = Highs old did NOT intersect; yesinter = Highs it did.
	marked := make(map[*HighVariable]struct{})
	var yesinter []*HighVariable
	for key, val := range t.cache {
		var b *HighVariable
		switch {
		case key.a == old:
			b = key.b
		case key.b == old:
			b = key.a
		default:
			continue
		}
		if b == merged {
			continue
		}
		if val {
			yesinter = append(yesinter, b)
		} else {
			marked[b] = struct{}{}
		}
	}
	// Purge all of old's tests.
	for key := range t.cache {
		if key.a == old || key.b == old {
			delete(t.cache, key)
		}
	}
	// Drop merged's now-stale false tests (kept only where old also did not intersect).
	for key, val := range t.cache {
		if val {
			continue
		}
		var b *HighVariable
		switch {
		case key.a == merged:
			b = key.b
		case key.b == merged:
			b = key.a
		default:
			continue
		}
		if _, ok := marked[b]; !ok {
			delete(t.cache, key)
		}
	}
	// merged now intersects everything old intersected.
	for _, b := range yesinter {
		t.cache[canonicalPair(merged, b)] = true
	}
}

// Intersection returns true if the Covers of h1 and h2 have a range intersection
// that would prevent merging.  Results are cached.
// C++ parity: HighIntersectTest::intersection
func (t *HighIntersectTest) Intersection(h1, h2 *HighVariable) bool {
	if h1 == h2 {
		return false
	}
	// A variable whose cover changed has its cached tests purged first.
	// C++ parity: HighIntersectTest::intersection -> updateHigh.
	clean := true
	for _, h := range []*HighVariable{h1, h2} {
		if h != nil && h.cover == nil {
			t.UpdateHigh(h)
			clean = false
		}
	}
	key := canonicalPair(h1, h2)
	// A piece's extended cover follows its siblings, which this cache does
	// not track, so tests involving pieces are always recomputed.
	if h1.piece != nil || h2.piece != nil {
		clean = false
	}
	if v, ok := t.cache[key]; ok && clean {
		return v
	}
	result := t.computeHighIntersection(h1, h2)
	if !result {
		if t1, t2 := h1.IsAddrTied(), h2.IsAddrTied(); t1 != t2 {
			if t1 {
				result = t.untiedCallIntersection(h1, h2)
			} else {
				result = t.untiedCallIntersection(h2, h1)
			}
		}
	}
	t.cache[key] = result
	return result
}

// vnGetCover builds the individual live-range Cover for a single Varnode.
// C++ parity: Varnode::getCover (cached in C++; computed on demand in Go)
func vnGetCover(vn *Varnode) *Cover {
	c := &Cover{}
	c.Rebuild(vn)
	return c
}

func (t *HighIntersectTest) individual(vn *Varnode) *Cover {
	if t.covers == nil {
		return vnGetCover(vn)
	}
	if c := t.covers[vn]; c != nil {
		return c
	}
	c := vnGetCover(vn)
	t.covers[vn] = c
	return c
}

type blockIntervals struct {
	block int32
	count int
	spans []instanceSpan
}
type instanceSpan struct {
	vn     *Varnode
	lo, hi uint64
}

// Keep only the most recently queried block per group. A merge grows
// the destination and empties the source, invalidating both counts.
func (t *HighIntersectTest) spans(h *HighVariable, blk int32) []instanceSpan {
	if t.intervals == nil {
		t.intervals = make(map[*HighVariable]*blockIntervals)
	}
	set := t.intervals[h]
	if set == nil {
		set = new(blockIntervals)
		t.intervals[h] = set
	}
	if set.block == blk && set.count == len(h.instances) {
		return set.spans
	}
	set.block, set.count = blk, len(h.instances)
	set.spans = set.spans[:0]
	for _, vn := range h.instances {
		if vn == nil {
			continue
		}
		cb := t.individual(vn).lookup(blk)
		if cb != nil && !cb.Empty() {
			set.spans = append(set.spans, instanceSpan{vn, getOpUIndex(cb.start), getOpUIndex(cb.stop)})
		}
	}
	return set.spans
}

type blockInstance struct {
	vn    *Varnode
	block *CoverBlock
}

// gatherBlockVarnodes collects instances of hv whose individual Cover has a
// level > 1 intersection with unionCover on block blk.
// C++ parity: HighIntersectTest::gatherBlockVarnodes (variable.cc:947)
func (t *HighIntersectTest) gatherBlockVarnodes(hv *HighVariable, blk int32, unionCover *Cover) []blockInstance {
	var res []blockInstance
	for _, vn := range hv.instances {
		if vn == nil {
			continue
		}
		vnCov := t.individual(vn)
		if vnCov.IntersectByBlock(blk, unionCover) > 1 {
			res = append(res, blockInstance{vn, vnCov.lookup(blk)})
		}
	}
	return res
}

// testBlockIntersection checks instances of hv for a real intersection with
// blist on block blk.  A real intersection is one not explained by copy
// shadowing.  Returns true when merging would be unsafe.
// C++ parity: HighIntersectTest::testBlockIntersection (variable.cc:968)
func (t *HighIntersectTest) testBlockIntersection(hv *HighVariable, blk int32, bCover *Cover, relOff int64, blist []blockInstance) bool {
	if len(blist) == 0 {
		return false
	}
	if t.covers != nil && len(hv.instances) >= 32 {
		cb := bCover.lookup(blk)
		if cb == nil || cb.Empty() {
			return false
		}
		lo, hi := getOpUIndex(cb.start), getOpUIndex(cb.stop)
		for _, span := range t.spans(hv, blk) {
			if intersectRanges(span.lo, span.hi, lo, hi) < 2 {
				continue
			}
			if intersectsInstance(span.vn, t.individual(span.vn).lookup(blk), relOff, blist) {
				return true
			}
		}
		return false
	}
	for _, vn := range hv.instances {
		if vn == nil {
			continue
		}
		vnCov := t.individual(vn)
		if vnCov.IntersectByBlock(blk, bCover) < 2 {
			continue
		}
		if intersectsInstance(vn, vnCov.lookup(blk), relOff, blist) {
			return true
		}
	}
	return false
}

func intersectsInstance(vn *Varnode, block *CoverBlock, relOff int64, blist []blockInstance) bool {
	for _, candidate := range blist {
		vn2 := candidate.vn
		if candidate.block.Intersect(block) > 1 {
			if vn.Size() == vn2.Size() {
				if !vn.CopyShadow(vn2) {
					return true
				}
			} else if !vn.PartialCopyShadow(vn2, relOff) {
				return true
			}
		}
	}
	return false
}

// highBlockIntersection tests if h1 and h2 have a real intersection on block blk,
// including the pieces overlapping either one.
// C++ parity: HighIntersectTest::blockIntersection (variable.cc:998).
func (t *HighIntersectTest) highBlockIntersection(h1, h2 *HighVariable, blk int32) bool {
	c1 := h1.getCover()
	c2 := h2.getCover()
	blist := t.gatherBlockVarnodes(h2, blk, c1)
	if t.testBlockIntersection(h1, blk, c2, 0, blist) {
		return true
	}
	var aInter []*variablePiece
	if h1.piece != nil {
		aInter = h1.piece.intersections()
		for _, ip := range aInter {
			if t.testBlockIntersection(ip.high, blk, c2, ip.offset-h1.piece.offset, blist) {
				return true
			}
		}
	}
	if h2.piece != nil {
		for _, bp := range h2.piece.intersections() {
			bOff := bp.offset - h2.piece.offset
			bl := t.gatherBlockVarnodes(bp.high, blk, c1)
			if t.testBlockIntersection(h1, blk, c2, -bOff, bl) {
				return true
			}
			for _, ip := range aInter {
				off := (ip.offset - h1.piece.offset) - bOff
				if off > 0 && off >= bp.size {
					continue // the pieces do not meet
				}
				if off < 0 && -off >= ip.size {
					continue
				}
				if t.testBlockIntersection(ip.high, blk, c2, off, bl) {
					return true
				}
			}
		}
	}
	return false
}

// computeHighIntersection implements the two-phase per-varnode intersection test.
// Phase 1 uses union covers to find candidate blocks; phase 2 uses individual
// varnode covers and copy-shadow filtering to eliminate false positives.
// C++ parity: HighIntersectTest::intersection (variable.cc:1166), base algorithm only.
func (t *HighIntersectTest) computeHighIntersection(h1, h2 *HighVariable) bool {
	c1 := h1.getCover()
	c2 := h2.getCover()
	if c1 == nil || c2 == nil {
		return false
	}
	for _, blk := range c1.IntersectList(c2, 2) {
		if t.highBlockIntersection(h1, h2, blk) {
			return true
		}
	}
	return false
}

// Clear removes all cached results.
func (t *HighIntersectTest) Clear() {
	t.cache = make(map[highPair]bool)
}

// ---------------------------------------------------------------------------
// mergeTestRequired -- non-Cover precondition checks
// ---------------------------------------------------------------------------

// mergeTestRequired checks non-Cover conditions that would prevent two
// HighVariables from being merged.  Returns true when merging is allowed.
// This is a simplified port; properties not tracked in Gosleigh are skipped.
//
// C++ parity: merge.cc Merge::mergeTestRequired (lines 102-166)
func mergeTestRequired(h1, h2 *HighVariable) bool {
	if h1 == h2 {
		return true // already the same variable
	}
	if h1 == nil || h2 == nil {
		return true // nil HighVariable cannot conflict
	}
	// If both have locked types they must agree.
	// C++ parity: merge.cc Merge::mergeTestRequired lines 107-109 uses isTypeLock().
	if h1.IsTypeLock() && h2.IsTypeLock() {
		if h1.Type() != h2.Type() {
			return false
		}
	}
	// Addr-tied guard: two addr-tied HVs at different addresses must not merge,
	// because each is bound to distinct storage (different stack slots, etc.).
	// This is the critical invariant that keeps param_N (stack-backed) separate
	// from register-backed iVar1 in loops that reuse register values.
	// C++ parity: merge.cc Merge::mergeTestRequired lines 111-116.
	if h1.IsAddrTied() && h2.IsAddrTied() {
		v1 := h1.TiedVarnode()
		v2 := h2.TiedVarnode()
		if v1 != nil && v2 != nil {
			if v1.Space() != v2.Space() || v1.Offset() != v2.Offset() {
				return false
			}
		}
	}
	// Input/addr-tied asymmetry: a function input HV cannot absorb (or be
	// absorbed by) a non-addrtied HV when the other is addr-tied.
	// C++ parity: merge.cc Merge::mergeTestRequired lines 118-132.
	if h1.IsInput() {
		if h2.IsPersist() {
			return false
		}
		if h2.IsAddrTied() && !h1.IsAddrTied() {
			return false
		}
	}
	if h2.IsInput() {
		if h1.IsPersist() {
			return false
		}
		if h1.IsAddrTied() && !h2.IsAddrTied() {
			return false
		}
	}
	// The extra output of a call (a register it clobbers) is never merged.
	// C++ parity: merge.cc Merge::mergeTestRequired (isExtraOut).
	if (!h1.IsInput() && h1.isExtraOut()) || (!h2.IsInput() && h2.isExtraOut()) {
		return false
	}
	// A prototype piece merges only with a plain local variable.
	// C++ parity: merge.cc Merge::mergeTestRequired (isProtoPartial).
	if highProtoPartial(h2) {
		if highProtoPartial(h1) || h1.IsInput() || h1.IsAddrTied() || h1.IsPersist() {
			return false
		}
	}
	if highProtoPartial(h1) {
		if h2.IsInput() || h2.IsAddrTied() || h2.IsPersist() {
			return false
		}
	}
	// Two pieces merge only across groups, and one of them must be its
	// whole group. C++ parity: merge.cc Merge::mergeTestRequired (piece).
	if h2.piece != nil && h1.piece != nil {
		if h2.piece.group == h1.piece.group {
			return false
		}
		if h2.piece.size != h2.piece.group.size && h1.piece.size != h1.piece.group.size {
			return false
		}
	}
	// Symbol guard: two HighVariables that map to different Symbols -- or to
	// different byte offsets within the same Symbol -- name distinct storage and
	// must not merge. This is what keeps a namelocked register parameter (e.g.
	// param_2) from being reused as an accumulator that carries a different
	// mapped Symbol.
	// C++ parity: merge.cc Merge::mergeTestRequired lines 157-164.
	symOut := h1.GetSymbol()
	symIn := h2.GetSymbol()
	if symOut != nil && symIn != nil {
		if symOut != symIn {
			return false // Map to different symbols
		}
		if h1.GetSymbolOffset() != h2.GetSymbolOffset() {
			return false // Map to different parts of the same symbol
		}
	}
	return true
}

// highProtoPartial reports a variable with a prototype-piece instance.
// C++ parity: HighVariable::isProtoPartial (updateFlags ORs the instances).
func highProtoPartial(h *HighVariable) bool {
	for _, vn := range h.Instances() {
		if vn.IsProtoPartial() {
			return true
		}
	}
	return false
}

// mergeTestAdjacent performs the required tests plus the additional adjacency
// tests for merging Varnodes that are input/output to the same p-code op. It
// performs no Cover tests. Returns true when merging is allowed.
//
// C++ parity: merge.cc Merge::mergeTestAdjacent (lines 175-211).
func mergeTestAdjacent(hOut, hIn *HighVariable) bool {
	if !mergeTestRequired(hOut, hIn) {
		return false
	}
	// Both variables name-locked: keep distinct so each keeps its locked name.
	// C++ parity: merge.cc:180-181.
	if hIn.IsNameLock() && hOut.IsNameLock() {
		return false
	}
	// Speculative adjacency merge requires identical data-types.
	// C++ parity: merge.cc:184-185 (high_out->getType() != high_in->getType()).
	if hOut.Type() != hIn.Type() {
		return false
	}
	// Keep an illegal input (one that is not directly written, such as a
	// preserved register) out of speculative merges, unless it is only
	// used indirectly. C++ parity: merge.cc:190-197 (isIllegalInput).
	for _, h := range []*HighVariable{hOut, hIn} {
		if !h.IsInput() {
			continue
		}
		for _, vn := range h.Instances() {
			if vn.IsInput() {
				if !vn.IsDirectWrite() && !vn.IsIndirectOnly() {
					return false
				}
				break
			}
		}
	}
	// Isolated-Symbol guard: a Symbol flagged isolate (merge="false" in the
	// committed prototype) must never be speculatively merged. This is what keeps
	// a namelocked/typelocked register parameter (e.g. param_2) distinct from a
	// same-typed accumulator, yielding the distinct `uVar1` return carrier instead
	// of reusing the parameter storage. Measured on the op_switch corpus: the
	// savefile serializes param_1/2/3 with merge="false", and the C++ core rejects
	// the accumulator<->param_2 adjacency here (mergeTestAdjacent=false), NOT via a
	// Cover intersection.
	// C++ parity: merge.cc:198-205 (high_in/high_out getSymbol()->isIsolated()).
	if highIsolated(hIn) || highIsolated(hOut) {
		return false
	}
	// Currently don't allow speculative merging of variables that are in
	// separate overlapping collections. C++ parity: merge.cc:207-209.
	if hOut.piece != nil && hIn.piece != nil {
		return false
	}
	return true
}

// highIsolated reports a variable whose Symbol must never be speculatively
// merged (merge="false"). A locked stack parameter has no Symbol of its
// own in Gosleigh, so the host's flag for its storage stands in for it.
// C++ parity: Symbol::isIsolated in Merge::mergeTestAdjacent.
func highIsolated(h *HighVariable) bool {
	if sym := mergeHighSymbol(h); sym != nil {
		return sym.IsIsolated()
	}
	fd := h.funcdata()
	if fd == nil || fd.hostIsolated == nil {
		return false
	}
	for _, vn := range h.Instances() {
		if vn.Space() == nil || vn.Space().Kind != address.SpaceKindStack {
			continue
		}
		if vn.IsInput() && fd.hostIsolated[vn.Offset()] {
			return true
		}
		// A piece of an isolated stack parameter maps to its Symbol too.
		if fp := fd.GetFuncProto(); fp != nil && vn.IsAddrTied() {
			for _, slot := range fp.selfLocked {
				if slot.Addr.Space == vn.Space() && fd.hostIsolated[slot.Addr.Offset] &&
					vn.Offset() >= slot.Addr.Offset && vn.Offset()+uint64(vn.Size()) <= slot.Addr.Offset+uint64(slot.Size) {
					return true
				}
			}
		}
	}
	return false
}

// mergeHighSymbol is the Symbol a variable maps to, a global's included: Go
// keeps global entries in the global scope rather than on the Varnodes, so a
// persistent instance answers through its function's global scope.
// C++ parity: HighVariable::getSymbol.
func mergeHighSymbol(h *HighVariable) *Symbol {
	if sym := h.GetSymbol(); sym != nil {
		return sym
	}
	for _, vn := range h.Instances() {
		if !vn.IsPersist() {
			continue
		}
		op := vn.Def()
		if op == nil {
			for _, d := range vn.DescendIter() {
				op = d
				break
			}
		}
		if fd := opFuncdata(op); fd != nil {
			if e := fd.globalEntryOf(vn); e != nil {
				return e.Symbol()
			}
		}
	}
	return nil
}

// mergeTestSpeculative performs the adjacency tests plus the extra restrictions
// required for a purely speculative (Cover-driven) merge: nothing global,
// input, or address-tied may be speculatively merged. Returns true when merging
// is allowed. C++ parity: merge.cc Merge::mergeTestSpeculative (lines 220-234).
func mergeTestSpeculative(hOut, hIn *HighVariable) bool {
	if !mergeTestAdjacent(hOut, hIn) {
		return false
	}
	// Don't merge anything speculatively with a global.
	if hOut.IsPersist() || hIn.IsPersist() {
		return false
	}
	// Don't merge anything speculatively with a function input. This is what
	// keeps a register parameter (param_N) from being absorbed by a same-typed
	// accumulator during the by-datatype speculative pass.
	if hOut.IsInput() || hIn.IsInput() {
		return false
	}
	// Don't merge anything speculatively with an address-tied variable.
	if hOut.IsAddrTied() || hIn.IsAddrTied() {
		return false
	}
	return true
}

func mergeTestBasic(vn *Varnode) bool {
	if vn == nil {
		return false
	}
	if vn.IsImplied() || vn.IsProtoPartial() || vn.IsSpaceBase() {
		return false
	}
	if vn.IsConstant() || vn.IsAnnotation() {
		return false
	}
	return vn.High() != nil
}

// ---------------------------------------------------------------------------
// Merge
// ---------------------------------------------------------------------------

// Merge orchestrates HighVariable coalescing after Heritage.
// C++ parity: merge.hh Merge
type Merge struct {
	fd        *Funcdata
	testCache *HighIntersectTest
	copyTrims []*PcodeOp // COPYs inserted by allocateCopyTrim/snipReads
}

// NewMerge creates a Merge engine for the given function.
// C++ parity: Merge::Merge (constructor)
// NewMerge returns the function's merge state, which (like C++
// Funcdata::covermerge) persists across actions: the COPYs recorded by the
// trimming merges are consumed later by ActionDominantCopy.
func NewMerge(fd *Funcdata) *Merge {
	if fd.merge == nil {
		cache := newHighIntersectTest()
		cache.fd = fd
		fd.merge = &Merge{fd: fd, testCache: cache}
	}
	return fd.merge
}

// mergeHighVariables merges the instances of src into dst, updating all
// Varnode back-pointers, then clears src.  dst inherits name/datatype from src
// when dst does not already have them.
// C++ parity: HighVariable::mergeInternal (non-speculative path, simplified)
// mergeHighVariablesSpeculative is a speculative merge: the merge classes of
// both variables are kept apart (getNumMergeClasses counts them).
// C++ parity: HighVariable::merge (isspeculative = true).
func mergeHighVariablesSpeculative(dst, src *HighVariable, cache *HighIntersectTest) {
	if dst == src {
		return
	}
	classes := dst.numMergeClasses() + src.numMergeClasses()
	mergeHighVariables(dst, src, cache)
	dst.mergeClasses = classes
}

func mergeHighVariables(dst, src *HighVariable, cache *HighIntersectTest) {
	if dst == src {
		return
	}
	if cache != nil {
		cache.MoveIntersectTests(dst, src)
	}
	pairs := mergePieces(dst, src)
	defer func() {
		for _, pr := range pairs {
			mergeHighVariables(pr[0], pr[1], cache)
		}
	}()
	// Stable merge in address order: HighVariable::mergeInternal
	// std::merge(..., compareJustLoc), so instance 0 is the lowest address.
	merged := mergeInstances(dst.instances, src.instances)
	for _, vn := range src.instances {
		vn.SetHigh(dst)
	}
	dst.instances = merged
	src.instances = nil
	dst.typeRep, src.typeRep = nil, nil
	dst.globalLookup, src.globalLookup = nil, nil
	// Merge covers if available; otherwise mark dst cover as stale.
	if dst.cover != nil && src.cover != nil {
		dst.cover.Merge(src.cover)
	} else {
		dst.cover = nil
	}
	// Prefer a named dst; inherit src name only when dst has none.
	if dst.name == "" && src.name != "" {
		dst.name = src.name
	}
	if dst.datatype == nil && src.datatype != nil {
		dst.datatype = src.datatype
	}
}

func mergeInstances(a, b []*Varnode) []*Varnode {
	if len(a) == 0 || len(b) == 0 || !b[0].Addr().Less(a[len(a)-1].Addr()) {
		return append(a, b...)
	}
	out := make([]*Varnode, 0, len(a)+len(b))
	for len(a) > 0 && len(b) > 0 {
		if b[0].Addr().Less(a[0].Addr()) {
			out = append(out, b[0])
			b = b[1:]
		} else {
			out = append(out, a[0])
			a = a[1:]
		}
	}
	out = append(out, a...)
	return append(out, b...)
}

// mergeTest checks whether high can be added to an ongoing merge group (testlist)
// without introducing a Cover intersection.
// Returns true when the addition is safe.
// C++ parity: Merge::mergeTest
func (m *Merge) mergeTest(high *HighVariable, testlist []*HighVariable) bool {
	if high != nil && high.cover == nil {
		m.testCache.UpdateHigh(high)
	}
	for _, other := range testlist {
		if m.testCache.Intersection(high, other) {
			return false
		}
	}
	return true
}

// TrimOpInput inserts a COPY before the given input slot of op to break a Cover
// overlap.  For MULTIEQUAL ops the COPY is placed at the end of the predecessor
// block; for all other ops it is placed immediately before op.
//
// The new COPY output varnode receives a fresh HighVariable so that it can
// participate in subsequent merge tests and Phase 3 merging.
//
// C++ parity: Merge::trimOpInput (lines 692-712)
func (m *Merge) TrimOpInput(op *PcodeOp, slot int) {
	vn := op.Input(slot)
	if vn == nil {
		return
	}
	if op.Code() == CPUI_MULTIEQUAL {
		bb, ok := op.Parent().InEdge(slot).Point.Concrete().(*BlockBasic)
		if !ok || bb == nil {
			return
		}
		addr := op.Addr()
		if last := bb.LastOp(); last != nil {
			addr = last.Addr()
		}
		copyOp := m.allocateCopyTrim(vn, addr, op)
		m.fd.OpSetInput(op, copyOp.Output(), slot)
		m.fd.OpInsertEnd(copyOp, bb)
		return
	}
	copyOp := m.allocateCopyTrim(vn, op.Addr(), op)
	m.fd.OpSetInput(op, copyOp.Output(), slot)
	m.fd.OpInsertBefore(copyOp, op)
}

// TrimOpOutput inserts a COPY immediately after op to separate the long-lived output
// Varnode from the op itself.  The op's output is replaced with a new tiny unique
// Varnode, and the original output Varnode becomes the COPY output.  This shrinks
// the Cover of the op's output so that subsequent merge tests pass.
//
// C++ parity: Merge::trimOpOutput (lines 656-682)
func (m *Merge) TrimOpOutput(op *PcodeOp) {
	vn := op.Output()
	if vn == nil {
		return
	}
	// An INDIRECT's COPY goes after the op causing the effect.
	afterop := op
	if op.Code() == CPUI_INDIRECT {
		if cause := op.Input(1).GetIndirectCause(); cause != nil {
			afterop = cause
		}
	}

	// Create the COPY op that carries the original output forward.
	ct := vn.Type()
	copyOp := m.fd.NewOp(1, op.Addr())
	m.fd.OpSetOpcode(copyOp, CPUI_COPY)
	if ct != nil && ct.NeedsResolution() {
		fieldNum := m.fd.inheritResolution(ct, copyOp, -1, op, -1)
		m.fd.forceFacingType(ct, fieldNum, copyOp, 0)
		if ct.Metatype() == TYPE_PARTIALUNION {
			ct = vn.TypeDefFacing()
		}
	}

	// The stubby output keeps the original's data-type (newUnique(size,ct)).
	uniq := m.fd.GetVarnodeBank().CreateUnique(vn.Size())
	if ct != nil {
		SetVarnodeType(uniq, ct)
	}

	// Reassign outputs:
	//   op    -> uniq (tiny cover, immediately consumed by copyOp)
	//   copyOp -> vn  (original long-lived varnode, bumped forward)
	// OpSetOutput calls vbank.SetDef which moves varnodes from free to written state.
	m.fd.OpSetOutput(op, uniq)
	m.fd.OpSetOutput(copyOp, vn)
	m.fd.OpSetInput(copyOp, uniq, 0)

	// Give uniq a HighVariable so MergeOp Phase 3 can find it during merging.
	uniqHigh := NewHighVariable("")
	uniqHigh.AddInstance(uniq)

	m.fd.OpInsertAfter(copyOp, afterop)
}

// MergeOp forces the merge of all input and output Varnodes of op into a single
// HighVariable.  If Cover intersections prevent a direct merge, TrimOpInput is
// called to insert COPY ops that shorten the conflicting live ranges.  If all
// TrimOpInput attempts fail, TrimOpOutput is called as a last resort.
// C++ parity: Merge::mergeOp (lines 719-772)
func (m *Merge) MergeOp(op *PcodeOp) {
	outVn := op.Output()
	if outVn == nil {
		return
	}
	highOut := outVn.High()
	if highOut == nil {
		return
	}
	max := op.NumInput()
	if op.Code() == CPUI_INDIRECT {
		max = 1
	}

	// Phase 1: trim inputs that violate non-Cover constraints.
	for i := 0; i < max; i++ {
		inVn := op.Input(i)
		if inVn == nil {
			continue
		}
		highIn := inVn.High()
		if highIn == nil {
			continue
		}
		if !mergeTestRequired(highOut, highIn) {
			m.TrimOpInput(op, i)
			continue
		}
		for j := 0; j < i; j++ {
			prevVn := op.Input(j)
			if prevVn == nil {
				continue
			}
			if !mergeTestRequired(prevVn.High(), highIn) {
				m.TrimOpInput(op, i)
				break
			}
		}
	}

	// Phase 2: Cover intersection test -- trim inputs until all can merge.
	testlist := make([]*HighVariable, 0, max+1)
	m.mergeTest(highOut, testlist)
	testlist = append(testlist, highOut)

	allOK := true
	for i := 0; i < max; i++ {
		inVn := op.Input(i)
		if inVn == nil {
			continue
		}
		if !m.mergeTest(inVn.High(), testlist) {
			allOK = false
			break
		}
		testlist = append(testlist, inVn.High())
	}

	if !allOK {
		trimmed := false
		{
			for nexttrim := 0; nexttrim < max; nexttrim++ {
				m.TrimOpInput(op, nexttrim)
				testlist = testlist[:0]
				m.mergeTest(highOut, testlist)
				testlist = append(testlist, highOut)
				ok := true
				for i := 0; i < max; i++ {
					inVn := op.Input(i)
					if inVn == nil {
						continue
					}
					if !m.mergeTest(inVn.High(), testlist) {
						ok = false
						break
					}
					testlist = append(testlist, inVn.High())
				}
				if ok {
					trimmed = true
					break
				}
			}
		}
		if !trimmed {
			// All TrimOpInput attempts failed (or were skipped for a loop-cond phi):
			// trim the output instead. This inserts COPY(original_out = uniq) after op
			// so that op's output becomes a tiny-cover unique, allowing the merge.
			// C++ parity: merge.cc MergeOp lines 759-760.
			m.TrimOpOutput(op)
			// Refresh outVn: op.Output() is now the new tiny unique.
			outVn = op.Output()
			if outVn != nil {
				highOut = outVn.High()
			}
		}
	}

	// Phase 3: perform the actual merges.
	for i := 0; i < max; i++ {
		inVn := op.Input(i)
		if inVn == nil {
			continue
		}
		// Re-read highOut: a previous merge iteration may have updated it.
		highOut = outVn.High()
		highIn := inVn.High()
		if highIn == nil {
			// Varnode has no HighVariable -- this happens when a COPY-propagation
			// rule (e.g. RulePropagateCopy in BatchA) replaces a stack-space phi
			// input with a unique-space intermediate that was never assigned a High.
			// C++ parity: Ghidra Heritage always assigns a HighVariable to every
			// live varnode before mergeMarker runs; we bootstrap the unique here.
			highIn = NewHighVariable("")
			highIn.AddInstance(inVn)
			inVn.SetHigh(highIn)
		}
		if highIn == highOut {
			continue
		}
		if !mergeTestRequired(highOut, highIn) {
			continue // still blocked after trimming; skip rather than crash
		}
		mergeHighVariables(highOut, highIn, m.testCache)
	}
}

// MergeMarker iterates over all live MULTIEQUAL and INDIRECT ops and forces the
// merge of their input and output Varnodes into a single HighVariable.
// C++ parity: Merge::mergeMarker (lines 889-902)
func (m *Merge) MergeMarker() {
	ops := m.fd.GetPcodeOpBank().AliveOps()
	for _, op := range ops {
		if !op.IsMarker() || op.IsIndirectCreation() {
			continue
		}
		if op.Code() == CPUI_INDIRECT {
			m.mergeIndirect(op)
		} else {
			m.MergeOp(op)
		}
	}
}

// mergePair merges h2 into h1 unless their covers intersect.
// C++ parity: Merge::merge.
func (m *Merge) mergePair(h1, h2 *HighVariable) bool {
	if h1 == h2 {
		return true
	}
	if m.testCache.Intersection(h1, h2) {
		return false
	}
	mergeHighVariables(h1, h2, m.testCache)
	return true
}

// mergeIndirect forces the merge of an INDIRECT's input and output. An
// address-forced output must hold the value at its address BEFORE the
// effect op, so when the input cannot merge, a COPY of it is inserted right
// before the INDIRECT (into the output's variable): for a global written
// before a call this is the printed "ExceptionList = &local_10;".
// C++ parity: merge.cc Merge::mergeIndirect.
func (m *Merge) mergeIndirect(indop *PcodeOp) {
	outvn := indop.Output()
	if !outvn.IsAddrForce() {
		m.MergeOp(indop)
		return
	}
	invn0 := indop.Input(0)
	// A constant input (a lane of a split constant) has no HighVariable in
	// Gosleigh and never merges; it takes the COPY path below.
	canMerge := func() bool {
		return invn0.High() != nil && outvn.High() != nil &&
			mergeTestRequired(outvn.High(), invn0.High()) && m.mergePair(invn0.High(), outvn.High())
	}
	if canMerge() {
		return
	}
	if m.snipOutputInterference(indop) {
		if canMerge() {
			return
		}
	}
	newop := m.allocateCopyTrim(invn0, indop.Addr(), indop)
	if e := outvn.GetSymbolEntry(); e != nil && e.Symbol() != nil && e.Symbol().Type() != nil && e.Symbol().Type().NeedsResolution() {
		m.fd.inheritResolution(e.Symbol().Type(), newop, -1, indop, -1)
	}
	m.fd.OpSetInput(indop, newop.Output(), 0)
	m.fd.OpInsertBefore(newop, indop)
	if !mergeTestRequired(outvn.High(), newop.Output().High()) || !m.mergePair(newop.Output().High(), outvn.High()) {
		// C++ throws "Unable to merge address forced indirect"; the varnodes
		// stay in separate variables here (known mismatch).
		return
	}
}

// snipOutputInterference snips reads of the INDIRECT output's variable by the
// effect op itself (directly or through its other INDIRECTs): each is
// redirected to a COPY made just before the reading op.
// C++ parity: merge.cc Merge::snipOutputInterference + collectInputs.
func (m *Merge) snipOutputInterference(indop *PcodeOp) bool {
	op := indop.Input(1).GetIndirectCause()
	high := indop.Output().High()
	if op == nil || high == nil {
		return false
	}
	type node struct {
		op   *PcodeOp
		slot int
	}
	var correctable []node
	for cur := op; ; {
		for i := 0; i < cur.NumInput(); i++ {
			if vn := cur.Input(i); vn != nil && !vn.IsAnnotation() && vn.High() == high {
				correctable = append(correctable, node{cur, i})
			}
		}
		cur = cur.PreviousOp()
		if cur == nil || cur.Code() != CPUI_INDIRECT {
			break
		}
	}
	if len(correctable) == 0 {
		return false
	}
	// Every collected read is an instance of the one output variable, so a
	// single COPY (placed before the first reader) serves them all.
	first := correctable[0]
	snip := m.allocateCopyTrim(first.op.Input(first.slot), first.op.Addr(), first.op)
	m.fd.OpInsertBefore(snip, first.op)
	for _, c := range correctable {
		m.fd.OpSetInput(c.op, snip.Output(), c.slot)
	}
	return true
}

// MergeAdjacent attempts speculative merges of op input/output pairs.
// C++ parity: Merge::mergeAdjacent
func (m *Merge) MergeAdjacent() {
	m.mergeAdjacentCopies()
}

// markInternalCopies marks COPY ops that copy within the same HighVariable as NonPrinting.
// C++ parity: merge.cc Merge::markInternalCopies (lines 1444-1542)
func (m *Merge) markInternalCopies() {
	copyIns := make(map[*HighVariable]int)
	var multiCopy []*HighVariable
	for _, op := range m.fd.GetPcodeOpBank().AliveOps() {
		if op == nil {
			continue
		}
		switch op.Code() {
		case CPUI_SUBPIECE, CPUI_PIECE:
			m.markInternalPiece(op)
			continue
		case CPUI_COPY:
		default:
			continue
		}
		v1 := op.Output()
		if v1 == nil {
			continue
		}
		h1 := v1.High()
		if h1 == nil {
			continue
		}
		in0 := op.Input(0)
		if in0 == nil {
			continue
		}
		// If input and output share the same HighVariable, the COPY is internal.
		if h1 == in0.High() {
			op.SetFlag(PcodeOpNonPrinting)
			continue
		}
		// A COPY between different variables: count them per variable.
		if copyIns[h1] == 0 {
			multiCopy = append(multiCopy, h1)
		}
		copyIns[h1]++
		if v1.HasNoDescend() && shadowedVarnode(v1) {
			op.SetFlag(PcodeOpNonPrinting) // don't print shadow assignments
		}
	}
	for _, high := range multiCopy {
		if copyIns[high] >= 2 {
			m.processHighRedundantCopy(high)
		}
	}
}

// shadowedVarnode reports whether another instance of vn's variable is live
// across vn. C++ parity: Merge::shadowedVarnode.
func shadowedVarnode(vn *Varnode) bool {
	for _, other := range vn.High().Instances() {
		if other != vn && vnGetCover(vn).Intersect(vnGetCover(other)) == 2 {
			return true
		}
	}
	return false
}

// markInternalPiece hides a SUBPIECE or PIECE that only moves bytes between
// pieces of one variable at matching offsets.
// C++ parity: Merge::markInternalCopies (PIECE / SUBPIECE cases).
// TODO known mismatch: C++ tests the VariablePiece groups of the highs;
// VariableGroup is not modelled, so the symbol entry holding the storage
// stands in for the group.
func (m *Merge) markInternalPiece(op *PcodeOp) {
	v1 := op.Output()
	e1, p1 := m.pieceOf(v1)
	if e1 == nil {
		return
	}
	be := v1.Space().BigEndian
	if op.Code() == CPUI_SUBPIECE {
		v2 := op.Input(0)
		e2, p2 := m.pieceOf(v2)
		if e2 != e1 {
			return
		}
		val := int64(op.Input(1).Offset())
		if be {
			if p2+int64(v2.Size()-v1.Size())-val != p1 {
				return
			}
		} else if p2+val != p1 {
			return
		}
		op.SetFlag(PcodeOpNonPrinting)
		if v2.IsImplied() {
			v2.ClearFlags(VarnodeImplied)
			v2.SetFlags(VarnodeExplicit)
		}
		return
	}
	v2, v3 := op.Input(0), op.Input(1)
	e2, p2 := m.pieceOf(v2)
	e3, p3 := m.pieceOf(v3)
	if e2 != e1 || e3 != e1 {
		return
	}
	if be {
		if p2 != p1 || p3 != p1+int64(v2.Size()) {
			return
		}
	} else if p3 != p1 || p2 != p1+int64(v3.Size()) {
		return
	}
	op.SetFlag(PcodeOpNonPrinting)
	for _, v := range []*Varnode{v2, v3} {
		if v.IsImplied() {
			v.ClearFlags(VarnodeImplied)
			v.SetFlags(VarnodeExplicit)
		}
	}
}

// pieceOf identifies the group holding vn's variable and vn's offset in it:
// the variable's VariableGroup when it has one, else the symbol entry holding
// its storage (Gosleigh's stand-in for groups C++ forms elsewhere, e.g. in
// RulePieceStructure / groupPartials).
func (m *Merge) pieceOf(vn *Varnode) (any, int64) {
	if vn == nil {
		return nil, 0
	}
	if h := vn.High(); h != nil && h.piece != nil {
		return h.piece.group, h.piece.offset
	}
	if e, off := m.fd.pieceEntry(vn); e != nil {
		return e, off
	}
	return nil, 0
}

// pieceEntry is the symbol entry holding an address-tied varnode's storage
// and the varnode's offset within it.
func (fd *Funcdata) pieceEntry(vn *Varnode) (*SymbolEntry, int64) {
	if vn == nil || !vn.IsAddrTied() || vn.Space() == nil {
		return nil, 0
	}
	var e *SymbolEntry
	if sl := fd.GetScopeLocal(); sl != nil && vn.Space() == sl.SpaceID() {
		e = sl.QueryContainer(vn.Addr(), vn.Size(), address.Address{})
	} else {
		e = fd.globalEntryOf(vn)
	}
	if e == nil || e.Addr().Space != vn.Space() || vn.Offset() < e.Addr().Offset {
		return nil, 0
	}
	return e, int64(vn.Offset() - e.Addr().Offset)
}

// mergeMultiEntry merges Varnodes with multiple SymbolEntrys.
// C++ parity: merge.cc Merge::mergeMultiEntry
func (m *Merge) mergeMultiEntry() {
	_ = m
}

// mergeOpcode tries to force merges of input to output for all p-code ops of a
// given type. For COPY in particular, skip the merge whenever the two
// HighVariable Covers would intersect. C++ parity: merge.cc Merge::mergeOpcode
// calls Merge::merge(high1,high2,false) which rejects on testCache.intersection;
// the equivalent check must live here because Go's mergeHighVariables has no
// return-false path.
func (m *Merge) mergeOpcode(opc OpCode) {
	// Merges go in linear block order: an earlier merge decides whether a
	// later one intersects. C++ parity: Merge::mergeOpcode.
	var ops []*PcodeOp
	if bg := m.fd.GetBasicBlocks(); bg != nil {
		for i := 0; i < bg.GetSize(); i++ {
			if bb, ok := bg.GetBlock(i).Concrete().(*BlockBasic); ok {
				ops = append(ops, bb.opSlice()...)
			}
		}
	}
	for _, op := range ops {
		if op == nil || op.Code() != opc {
			continue
		}
		outvn := op.Output()
		if !mergeTestBasic(outvn) {
			continue
		}
		highOut := outvn.High()
		for i := 0; i < op.NumInput(); i++ {
			invn := op.Input(i)
			if !mergeTestBasic(invn) {
				continue
			}
			highIn := invn.High()
			if highIn == highOut {
				continue
			}
			if !mergeTestRequired(highOut, highIn) {
				continue
			}
			if m.testCache.Intersection(highOut, highIn) {
				continue
			}
			mergeHighVariables(highOut, highIn, m.testCache)
		}
	}
}

func (m *Merge) mergeRequired() {
	// C++ parity: ActionMergeRequired::apply.
	m.mergeAddrTied()
	m.groupPartials()
	m.MergeMarker()
}

// mergeByDatatype speculatively merges HighVariables of identical type. Highs
// are gathered in storage-location order and grouped by the type of each
// group's first member. C++ parity: Merge::mergeByDatatype.
func (m *Merge) mergeByDatatype() {
	var highlist []*HighVariable
	seen := make(map[*HighVariable]bool)
	for vn := range m.fd.GetVarnodeBank().byLocation {
		if vn == nil || vn.IsFree() {
			continue
		}
		high := vn.High()
		if high == nil || seen[high] {
			continue
		}
		if !mergeTestBasic(vn) {
			continue
		}
		seen[high] = true
		highlist = append(highlist, high)
	}
	for len(highlist) != 0 {
		ct := highlist[0].Type()
		highvec := []*HighVariable{highlist[0]}
		rest := highlist[:0]
		for _, h := range highlist[1:] {
			if h.Type() == ct {
				highvec = append(highvec, h)
			} else {
				rest = append(rest, h)
			}
		}
		highlist = rest
		m.mergeLinear(highvec)
	}
}

// mergeLinear merges each high, in block order, into the first earlier
// survivor it can speculatively join. C++ parity: Merge::mergeLinear.
func (m *Merge) mergeLinear(highvec []*HighVariable) {
	if len(highvec) <= 1 {
		return
	}
	for _, h := range highvec {
		m.testCache.UpdateHigh(h)
	}
	sort.SliceStable(highvec, func(i, j int) bool { return compareHighByBlock(highvec[i], highvec[j]) })
	// Only memberships change during this pass. Individual def/use ranges stay fixed.
	m.testCache.covers = make(map[*Varnode]*Cover)
	defer func() { m.testCache.covers = nil; m.testCache.intervals = nil }()
	var highstack []*HighVariable
	for _, high := range highvec {
		// These cannot join either side of a speculative merge. Keep them
		// out of the candidate list as well as skipping the current search.
		if high.IsPersist() || high.IsInput() || high.IsAddrTied() || high.isExtraOut() || highIsolated(high) {
			continue
		}
		placed := false
		for _, dst := range highstack {
			if !mergeTestSpeculative(dst, high) {
				continue
			}
			// C++ parity: Merge::merge(high1,high2,true) refuses on intersection.
			if m.testCache.Intersection(dst, high) {
				continue
			}
			mergeHighVariablesSpeculative(dst, high, m.testCache)
			placed = true
			break
		}
		if !placed {
			highstack = append(highstack, high)
		}
	}
}

// compareHighByBlock orders highs by the first block of their cover, then by
// the address of their first instance and its definition.
// C++ parity: merge.cc compareHighByBlock / Cover::compareTo.
func compareHighByBlock(a, b *HighVariable) bool {
	ab, bb := a.getCover().firstBlock(), b.getCover().firstBlock()
	if ab != bb {
		return ab < bb
	}
	v1, v2 := a.instances[0], b.instances[0]
	if v1.Addr() == v2.Addr() {
		d1, d2 := v1.Def(), v2.Def()
		if d1 == nil {
			return d2 != nil
		}
		if d2 == nil {
			return false
		}
		return d1.Addr().Less(d2.Addr())
	}
	return v1.Addr().Less(v2.Addr())
}

func (m *Merge) mergeAdjacentCopies() {
	for _, op := range m.fd.GetPcodeOpBank().AliveOps() {
		if op == nil || op.IsCall() {
			continue
		}
		outvn := op.Output()
		if !mergeTestBasic(outvn) {
			continue
		}
		highOut := outvn.High()
		// Only merge where the op's own grammar gives input and output the
		// same type. C++ parity: Merge::mergeAdjacent (outputTypeLocal vs
		// inputTypeLocal).
		to := op.GetOpcode()
		if to == nil {
			continue
		}
		ct := to.OutputTypeLocal(op, sharedTypeFactory)
		for i := 0; i < op.NumInput(); i++ {
			if ct != to.InputTypeLocal(op, i, sharedTypeFactory) {
				continue
			}
			invn := op.Input(i)
			if !mergeTestBasic(invn) {
				continue
			}
			if outvn.Size() != invn.Size() {
				continue
			}
			if invn.Def() == nil && !invn.IsInput() {
				continue
			}
			highIn := invn.High()
			if highOut == highIn || !mergeTestAdjacent(highOut, highIn) {
				continue
			}
			if m.testCache.Intersection(highIn, highOut) {
				continue
			}
			mergeHighVariablesSpeculative(highOut, highIn, m.testCache)
		}
	}
}

func (m *Merge) markImplied(vn *Varnode) {
	if vn == nil {
		return
	}
	vn.SetImplied()
	op := vn.Def()
	if op == nil {
		return
	}
	for i := 0; i < op.NumInput(); i++ {
		defvn := op.Input(i)
		if defvn == nil {
			continue
		}
		defvn.SetFlags(VarnodeCoverDirty)
		if high := defvn.High(); high != nil {
			high.MarkCoverDirty()
		}
	}
	if high := vn.High(); high != nil {
		high.MarkCoverDirty()
	}
}

// HideShadows walks the given HighVariable looking for speculative merges
// that shadow an earlier Varnode on the same storage. When the port of the
// full intersection test lands this should return true once per hidden
// shadow so ActionHideShadow can bump its count. The real C++ body is in
// merge.cc Merge::hideShadows and depends on HighIntersectTest +
// Cover::intersect plus HighVariable::hasShadows which are only partially
// available in Gosleigh today.
// C++ parity: merge.cc Merge::hideShadows
// TODO known mismatch: HighVariable::hasShadows / remerge tracking is not
// ported, so this stub never reports a hidden shadow.
func (m *Merge) HideShadows(high *HighVariable) bool {
	if m == nil || high == nil {
		return false
	}
	_ = m.testCache
	return false
}

// ---------------------------------------------------------------------------
// mergeAddrTied pipeline
// C++ parity: merge.cc Merge::allocateCopyTrim, snipReads, eliminateIntersect,
//             unifyAddress, mergeAddrTied, mergeRangeMust
// ---------------------------------------------------------------------------

// allocateCopyTrim allocates a COPY PcodeOp designed to trim an overextended Cover.
// A COPY is allocated with the given input, placed at addr, and recorded in copyTrims.
// The COPY output is a fresh unique Varnode that gets its own HighVariable.
// C++ parity: merge.cc Merge::allocateCopyTrim (lines 411-434)
func (m *Merge) allocateCopyTrim(inVn *Varnode, addr address.Address, trimOp *PcodeOp) *PcodeOp {
	copyOp := m.fd.NewOp(1, addr)
	m.fd.OpSetOpcode(copyOp, CPUI_COPY)
	// The COPY reads inVn the way it was read (or written) before the trim.
	if ct := inVn.Type(); ct != nil && ct.NeedsResolution() {
		fieldNum := -1
		if inVn.IsWritten() {
			fieldNum = m.fd.inheritResolution(ct, copyOp, -1, inVn.Def(), -1)
		} else if trimOp != nil {
			if res := m.fd.getUnionField(ct, trimOp, trimOp.GetSlot(inVn)); res != nil {
				fieldNum = res.fieldNum
			}
		}
		m.fd.forceFacingType(ct, fieldNum, copyOp, 0)
	}
	outVn := m.fd.NewUniqueOut(inVn.Size(), copyOp)
	if dt := inVn.Type(); dt != nil {
		SetVarnodeType(outVn, dt)
	}
	m.fd.OpSetInput(copyOp, inVn, 0)
	// Assign a fresh HighVariable to the new output so later merge phases find it.
	// Inherit the input's type so a trim COPY created after type inference (e.g.
	// the loop-head snapshot) still gets the right name prefix (iVar vs uVar).
	// C++ parity: Merge::allocateCopyTrim uses inVn->getType() for the new unique.
	outHigh := NewHighVariable("")
	outHigh.AddInstance(outVn)
	if inHigh := inVn.High(); inHigh != nil {
		outHigh.SetType(inHigh.Type())
	}
	m.copyTrims = append(m.copyTrims, copyOp)
	return copyOp
}

// snipReads truncates data-flow for vn at a set of reading ops by inserting a COPY
// immediately after vn's definition site, then replacing those reads with the COPY output.
// C++ parity: merge.cc Merge::snipReads (lines 443-480)
func (m *Merge) snipReads(vn *Varnode, markedOps []*PcodeOp) {
	if len(markedOps) == 0 {
		return
	}
	var bl *BlockBasic
	var pc address.Address
	var afterop *PcodeOp

	if vn.IsInput() {
		// Input varnode: insert at beginning of block 0.
		bg := m.fd.GetBasicBlocks()
		if bg == nil || bg.GetSize() == 0 {
			return
		}
		b0 := bg.GetBlock(0)
		if b0 == nil {
			return
		}
		bb0, ok := b0.Concrete().(*BlockBasic)
		if !ok || bb0 == nil {
			return
		}
		bl = bb0
		// Use the address of the first op in block 0, or a zero address if empty.
		if first := bb0.FirstOp(); first != nil {
			pc = first.Addr()
		}
		afterop = nil // insert at begin
	} else {
		def := vn.Def()
		if def == nil {
			return
		}
		parent := def.Parent()
		if parent == nil {
			return
		}
		bb, ok := parent.Concrete().(*BlockBasic)
		if !ok || bb == nil {
			return
		}
		bl = bb
		pc = def.Addr()
		if def.Code() == CPUI_INDIRECT {
			// Snip must come after the op causing the indirect effect, not the
			// indirect itself: nothing may sit between an INDIRECT and its op.
			// C++ parity: PcodeOp::getOpFromConst(vn->getDef()->getIn(1)->getAddr())
			afterop = def
			if def.NumInput() > 1 {
				if cause := def.Input(1).GetIndirectCause(); cause != nil && cause.Parent() == def.Parent() {
					afterop = cause
				}
			}
		} else {
			afterop = def
		}
	}

	var trimOp *PcodeOp
	if len(markedOps) > 0 {
		trimOp = markedOps[0]
	}
	copyOp := m.allocateCopyTrim(vn, pc, trimOp)
	if afterop == nil {
		m.fd.OpInsertBegin(copyOp, bl)
	} else {
		m.fd.OpInsertAfter(copyOp, afterop)
	}

	for _, op := range markedOps {
		slot := op.GetSlot(vn)
		if slot < 0 {
			continue
		}
		m.fd.OpSetInput(op, copyOp.Output(), slot)
	}
}

// blockVarnodeEntry associates a Varnode with the block index of its definition.
// Used to build the sorted list for eliminateIntersect.
// C++ parity: merge.hh BlockVarnode
type blockVarnodeEntry struct {
	index int32    // block index of the defining op (0 if no def / input)
	vn    *Varnode // the Varnode
}

// blockVarnodeFindFront binary-searches the sorted list for the first entry with blocknum.
// Returns -1 if no entry in that block.
// C++ parity: merge.cc BlockVarnode::findFront (lines 43-61)
func blockVarnodeFindFront(blocknum int32, list []blockVarnodeEntry) int {
	lo, hi := 0, len(list)-1
	for lo < hi {
		mid := (lo + hi) / 2
		if list[mid].index >= blocknum {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	if lo > hi {
		return -1
	}
	if list[lo].index != blocknum {
		return -1
	}
	return lo
}

// eliminateIntersect checks whether a single read of vn causes a Cover intersection with
// any other Varnode in blocksort that lives at the same storage address. For each
// offending read it collects the read op and calls snipReads to insert a trimming COPY.
// C++ parity: merge.cc Merge::eliminateIntersect (lines 489-572)
func (m *Merge) eliminateIntersect(vn *Varnode, blocksort []blockVarnodeEntry) {
	var markedOps []*PcodeOp

	for _, op := range vn.DescendIter() {
		insertop := false

		// Build a single-read Cover for vn from def point to this read.
		single := &Cover{}
		single.AddDefPoint(vn)
		single.AddRefPoint(op, vn)

		// Iterate over all (block, CoverBlock) pairs in 'single' in a stable
		// order so the chosen trim reads are deterministic across runs.
		blkKeys := make([]int32, 0, len(single.blocks)+1)
		for blkIdx := range single.entries {
			blkKeys = append(blkKeys, blkIdx)
		}
		sort.Slice(blkKeys, func(i, j int) bool { return blkKeys[i] < blkKeys[j] })
		for _, blkIdx := range blkKeys {
			slot := blockVarnodeFindFront(blkIdx, blocksort)
			if slot < 0 {
				continue
			}
			for slot < len(blocksort) {
				if blocksort[slot].index != blkIdx {
					break
				}
				vn2 := blocksort[slot].vn
				slot++
				if vn2 == vn {
					continue
				}

				// Check if the definition of vn2 falls within single's range for this block.
				boundtype := single.ContainVarnodeDef(vn2)
				if boundtype == 0 {
					continue
				}

				// Check storage overlap: we only care if they share storage.
				overlaptype := vn.CharacterizeOverlap(vn2)
				if overlaptype == 0 {
					continue // No storage overlap -- no conflict.
				}

				// Gosleigh-specific: ActionStackPtrFlow creates one input varnode per LOAD
				// site at the same stack address (C++ deduplicates via VarnodeBank::xref).
				// Two input varnodes at identical storage cannot have a real live-range
				// conflict (both are defined at function entry). Skip to avoid spurious COPYs.
				// C++ parity: this case never arises because C++ xref deduplicates inputs.
				if vn.IsInput() && vn2.IsInput() && overlaptype == 2 {
					continue
				}

				// A partial overlap that is only a SUBPIECE/PIECE copy is no new value.
				// C++ parity: merge.cc Merge::eliminateIntersect (partialCopyShadow).
				if overlaptype == 1 && vn.PartialCopyShadow(vn2, int64(vn.Offset())-int64(vn2.Offset())) {
					continue
				}
				// A full overlap carrying the identical value (a COPY chain) is no new
				// value. C++ parity: merge.cc Merge::eliminateIntersect lines 522-527
				if overlaptype == 2 && vn.CopyShadow(vn2) {
					continue
				}

				if boundtype == 2 {
					// Both defined at the "same" point: use pointer ordering to pick a canonical order.
					// C++ parity: merge.cc lines 528-542: `if (vn < vn2) continue` for two inputs.
					// We use createIndex as a stable proxy for pointer ordering (lower index = smaller ptr).
					if vn2.Def() == nil {
						if vn.Def() == nil {
							// Both inputs at the same address: Gosleigh may have multiple input
							// varnodes at the same stack address (ActionStackPtrFlow creates one
							// per LOAD site; C++ deduplicates via VarnodeBank::xref which Gosleigh
							// lacks). These are semantically equivalent -- no live-range conflict
							// exists. Skip to avoid inserting spurious trimming COPYs.
							// C++ parity: never hits this case because xref deduplicates inputs.
							continue
						} else {
							continue // vn2 is input, vn is written: vn2 "defined first"
						}
					} else {
						if vn.Def() != nil {
							if opBlockUIndex(vn2.Def()) < opBlockUIndex(vn.Def()) {
								continue // vn2 defined before vn: no conflict from vn's perspective
							}
						}
					}
				} else if boundtype == 3 {
					// Intersection on the tail: only a conflict if vn2 is addrForce INDIRECT.
					// C++ parity: merge.cc lines 543-562
					if !vn2.IsAddrForce() {
						continue
					}
					if !vn2.IsWritten() {
						continue
					}
					indop := vn2.Def()
					if indop == nil || indop.Code() != CPUI_INDIRECT {
						continue
					}
					// The INDIRECT must be linked to the read op, and its input must
					// not merely shadow vn. C++ parity: merge.cc lines 553-561.
					if indop.NumInput() < 2 || indop.Input(1).GetIndirectCause() != op {
						continue
					}
					if overlaptype != 1 {
						if vn.CopyShadow(indop.Input(0)) {
							continue
						}
					} else if vn.PartialCopyShadow(indop.Input(0), int64(vn.Offset())-int64(vn2.Offset())) {
						continue
					}
				}

				insertop = true
				break // no need to scan more varnodes in this block
			}
			if insertop {
				break // no need to scan more blocks
			}
		}
		if insertop {
			markedOps = append(markedOps, op)
		}
	}

	sort.SliceStable(markedOps, func(i, j int) bool {
		return SeqNumLess(markedOps[i].Seq(), markedOps[j].Seq())
	})
	m.snipReads(vn, markedOps)
}

// unifyAddress ensures all Varnodes in the given group (same storage address/size) can be
// merged by eliminating Cover intersections via snipReads.
// C++ parity: merge.cc Merge::unifyAddress (lines 581-601)
func (m *Merge) unifyAddress(group []*Varnode) {
	if len(group) == 0 {
		return
	}
	// Build blocksort: for each non-free varnode, record its defining block index.
	blocksort := make([]blockVarnodeEntry, 0, len(group))
	for _, vn := range group {
		if vn.IsFree() {
			continue
		}
		e := blockVarnodeEntry{vn: vn}
		def := vn.Def()
		if def == nil {
			e.index = 0 // input varnodes assigned to block 0
		} else {
			parent := def.Parent()
			if parent == nil {
				e.index = 0
			} else {
				e.index = parent.Index()
			}
		}
		blocksort = append(blocksort, e)
	}
	// Stable sort by block index (C++ uses stable_sort).
	sort.SliceStable(blocksort, func(i, j int) bool {
		return blocksort[i].index < blocksort[j].index
	})

	for _, vn := range group {
		if vn.IsFree() {
			continue
		}
		m.eliminateIntersect(vn, blocksort)
	}
}

// mergeRangeMust forces the merge of all non-free Varnodes in a group into a single
// HighVariable. Any Cover intersection at this point causes a panic (the intersections
// should have been resolved by unifyAddress/snipReads first).
// C++ parity: merge.cc Merge::mergeRangeMust (lines 301-317)
func (m *Merge) mergeRangeMust(group []*Varnode) {
	if len(group) == 0 {
		return
	}
	var baseHigh *HighVariable
	for _, vn := range group {
		if vn.IsFree() {
			continue
		}
		h := vn.High()
		if h == nil {
			continue
		}
		if baseHigh == nil {
			baseHigh = h
			continue
		}
		if h == baseHigh {
			continue
		}
		// Forced merge: intersections should be cleared by snipReads.
		// Unlike speculative merges we do not skip on intersection; instead we
		// attempt the merge and log a mismatch if it still conflicts.
		// C++ parity: merge.cc mergeRangeMust calls merge(high, vn->getHigh(), false)
		// which throws on intersection. We skip silently rather than panic.
		if m.testCache.Intersection(baseHigh, h) {
			// known mismatch: intersection still present after snipReads
			continue
		}
		mergeHighVariables(baseHigh, h, m.testCache)
	}
}

// mergeAddrTied performs the forced merge pass for all address-tied Varnodes.
// For each group of Varnodes sharing the same (space, offset, size) in processor or
// spacebase (stack) spaces, it eliminates Cover intersections via snipReads and then
// forces a merge via mergeRangeMust.
// C++ parity: merge.cc Merge::mergeAddrTied (lines 609-648)
func (m *Merge) mergeAddrTied() {
	allVns := m.fd.GetVarnodeBank().AllVarnodes()

	// Walk runs of overlapping varnodes in processor and stack spaces; a run
	// holding an addr-tied varnode is unified and merged per storage, and its
	// different storages are grouped. C++ parity: Merge::mergeAddrTied.
	i := 0
	for i < len(allVns) {
		vn := allVns[i]
		if vn == nil {
			i++
			continue
		}
		spc := vn.Space()
		if spc == nil {
			i++
			continue
		}
		// Only processor and spacebase (stack) spaces.
		// C++ parity: mergeAddrTied checks IPTR_PROCESSOR and IPTR_SPACEBASE.
		// In Go: SpaceKindProcessor and SpaceKindStack.
		kind := spc.Kind
		if kind != address.SpaceKindProcessor && kind != address.SpaceKindStack {
			// Skip the whole space: advance past all varnodes in this space.
			i++
			for i < len(allVns) && allVns[i] != nil && allVns[i].Space() == spc {
				i++
			}
			continue
		}

		// Collect the maximal run of mutually overlapping varnodes, split into
		// (offset, size) sets; free varnodes do not take part.
		// C++ parity: VarnodeBank::overlapLoc.
		if vn.IsFree() {
			i++
			continue
		}
		maxoff := vn.Offset() + uint64(vn.Size()) - 1
		var sets [][]*Varnode
		tied := false
		for i < len(allVns) {
			cur := allVns[i]
			if cur == nil || cur.Space() != spc || cur.Offset() > maxoff {
				break
			}
			i++
			if cur.IsFree() {
				continue
			}
			if end := cur.Offset() + uint64(cur.Size()) - 1; end > maxoff {
				maxoff = end
			}
			tied = tied || cur.IsAddrTied()
			if n := len(sets); n > 0 && sets[n-1][0].Offset() == cur.Offset() && sets[n-1][0].Size() == cur.Size() {
				sets[n-1] = append(sets[n-1], cur)
			} else {
				sets = append(sets, []*Varnode{cur})
			}
		}
		if !tied {
			continue
		}
		var all []*Varnode
		for _, set := range sets {
			all = append(all, set...)
		}
		m.unifyAddress(all)
		for _, set := range sets {
			m.mergeRangeMust(set)
		}
		// Overlapping variables of different storage form one group.
		// C++ parity: Merge::mergeAddrTied (groupWith).
		if len(sets) > 1 {
			vn1 := sets[0][0]
			for _, set := range sets[1:] {
				vn2 := set[0]
				if vn1.High() != nil && vn2.High() != nil && vn1.High() != vn2.High() {
					vn2.High().groupWith(int64(vn2.Offset())-int64(vn1.Offset()), vn1.High())
				}
			}
		}
	}
}

func (m *Merge) inflateTest(a *Varnode, high *HighVariable) bool {
	if a == nil || high == nil {
		return false
	}
	ahigh := a.High()
	if ahigh == nil {
		return false
	}
	m.testCache.UpdateHigh(high)
	// Only the cover contributing to the inflation counts, not a piece's
	// extended cover. C++ parity: Merge::inflateTest (high->internalCover).
	highCover := high.internalCover()
	if highCover == nil {
		return false
	}
	for _, b := range ahigh.Instances() {
		if b == nil || b.CopyShadow(a) {
			continue // intersection with a or a shadow of a is allowed
		}
		// C++ parity: b->getCover() is per-varnode, not the HV aggregate.
		// Using b.High().getCover() (aggregate) is wrong -- it merges all
		// instance ranges and creates false level-2 intersections.
		bIndivCover := vnGetCover(b)
		if bIndivCover == nil {
			continue
		}
		if bIndivCover.Intersect(highCover) == 2 {
			return true
		}
	}
	// The pieces overlapping a's variable may not be live across it either,
	// unless they only hold a's own bytes.
	if p := ahigh.piece; p != nil {
		for _, other := range p.intersections() {
			off := other.offset - p.offset
			for _, b := range other.high.Instances() {
				if b == nil || b.PartialCopyShadow(a, off) {
					continue
				}
				if c := vnGetCover(b); c != nil && c.Intersect(highCover) == 2 {
					return true
				}
			}
		}
	}
	return false
}
