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
	"fmt"

	"github.com/knewstimek/gosleigh/pkg/address"
)

// AliasChecker + MapState::gatherOpen subset.
//
// C++ parity: varmap.cc AliasChecker::gatherAdditiveBase (L741),
// AliasChecker::gatherOffset (L817), AliasChecker::gatherInternal (L660),
// MapState::gatherOpen (L1211), MapState::addRange (L896),
// ScopeLocal::restructure open-range branch (L1313-1318),
// ScopeLocal::adjustFit (L587), ScopeLocal::createEntry (L617),
// ScopeLocal::buildVariableName (L548).
//
// This is the half of ScopeLocal::restructureVarnode that recovers a stack
// object which is never addressed as a whole Varnode: an array reached only
// through a computed pointer (PTRSUB(sp,off) + PTRADD(.,index,step)). The
// fixed-Varnode half already lives in rangehint.go / scopelocal_ext.go.
//
// Deliberate scope limits (each is a known mismatch, not an approximation of
// something we could have ported here):
//   - MapState::addGuard (the LoadGuard arm of gatherOpen) is unreachable:
//     heritage.go declares loadGuards/storeGuards but nothing fills them and
//     Funcdata exposes no getLoadGuards(). The AliasChecker arm alone recovers
//     the pointer references this port needs.
//   - AliasChecker::deriveBoundaries / hasLocalAlias / markUnaliased are not
//     ported. They only feed Varnode::nolocalalias marking, which is a separate
//     (still unported) branch of restructureVarnode; gatherOpen itself never
//     consults the boundaries.
//   - The full RangeHint merge loop (merge/attemptJoin/absorb across offsets)
//     is not ported, so an open hint whose start coincides with an existing
//     fixed stack slot is dropped instead of merged. Only open hints that fall
//     in a gap of the fixed layout create Symbols.

// aliasAddBase is a pointer Varnode into the analyzed space plus the (optional)
// non-constant index value that was added into it.
// C++ parity: varmap.hh AliasChecker::AddBase.
type aliasAddBase struct {
	base  *Varnode
	index *Varnode
}

// gatherAdditiveBase collects the result Varnode of every additive expression
// rooted at startvn, together with the last non-constant index Varnode seen on
// the way. A "sum" is any chain of INT_ADD / INT_SUB / PTRADD / PTRSUB /
// SEGMENTOP / COPY.
//
// The index Varnode is carried the way C++ carries it: `indexvn` is a single
// local that is re-assigned while walking one Varnode's descendants, so a later
// descendant inherits whatever an earlier one stored, and the AddBase pushed
// for the Varnode itself uses the last value. That is load-bearing (it is what
// makes a LOAD off a PTRADD report "has an index"), so it is reproduced
// literally rather than tidied into per-descendant state.
//
// C++ parity: varmap.cc AliasChecker::gatherAdditiveBase (L741).
func gatherAdditiveBase(startvn *Varnode) []aliasAddBase {
	if startvn == nil {
		return nil
	}
	var addbase []aliasAddBase
	vnqueue := []aliasAddBase{{base: startvn}}
	startvn.SetMark()
	push := func(subvn *Varnode, indexvn *Varnode) {
		if subvn == nil || subvn.IsMark() {
			return
		}
		subvn.SetMark()
		vnqueue = append(vnqueue, aliasAddBase{base: subvn, index: indexvn})
	}
	for i := 0; i < len(vnqueue); i++ {
		vn := vnqueue[i].base
		indexvn := vnqueue[i].index
		nonadduse := false
		for _, op := range vn.DescendIter() {
			if op == nil {
				continue
			}
			switch op.Code() {
			case CPUI_COPY:
				// A COPY is both a non-additive use and part of the sum.
				nonadduse = true
				push(op.Output(), indexvn)
			case CPUI_INT_SUB:
				if vn == op.Input(1) { // Subtracting the pointer
					nonadduse = true
					break
				}
				if othervn := op.Input(1); othervn != nil && !othervn.IsConstant() {
					indexvn = othervn
				}
				push(op.Output(), indexvn)
			case CPUI_INT_ADD, CPUI_PTRADD:
				othervn := op.Input(1)
				if othervn == vn {
					othervn = op.Input(0)
				}
				if othervn != nil && !othervn.IsConstant() {
					indexvn = othervn
				}
				fallthrough
			case CPUI_PTRSUB, CPUI_SEGMENTOP:
				push(op.Output(), indexvn)
			default:
				nonadduse = true // Used in a non-additive expression
			}
		}
		if nonadduse {
			addbase = append(addbase, aliasAddBase{base: vn, index: indexvn})
		}
	}
	for _, entry := range vnqueue {
		entry.base.ClearMark()
	}
	return addbase
}

// Shared additive subtrees can be reached from many stack references.
// Keep the memo local to a single walk of the unchanged def-use graph.
type aliasOffsets map[*Varnode]uint64

// gather sums the constant terms of the additive expression rooted
// at vn, walking backwards through additive ops only.
// C++ parity: varmap.cc AliasChecker::gatherOffset (L817).
func (offsets aliasOffsets) gather(vn *Varnode) uint64 {
	if vn == nil {
		return 0
	}
	if vn.IsConstant() {
		return vn.Offset()
	}
	if off, ok := offsets[vn]; ok {
		return off
	}
	def := vn.Def()
	if def == nil {
		return 0
	}
	var retval uint64
	switch def.Code() {
	case CPUI_COPY:
		retval = offsets.gather(def.Input(0))
	case CPUI_PTRSUB, CPUI_INT_ADD:
		retval = offsets.gather(def.Input(0)) + offsets.gather(def.Input(1))
	case CPUI_INT_SUB:
		retval = offsets.gather(def.Input(0)) - offsets.gather(def.Input(1))
	case CPUI_PTRADD:
		othervn := def.Input(2)
		idx := def.Input(1)
		retval = offsets.gather(def.Input(0))
		if idx != nil && idx.IsConstant() && othervn != nil {
			retval += idx.Offset() * othervn.Offset()
		} else if othervn != nil && othervn.Offset() == 1 {
			// A PTRADD with step 1 has to be treated exactly like ADD+MULT,
			// because a plain MULT truncates the ADD tree.
			retval += offsets.gather(idx)
		}
	case CPUI_SEGMENTOP:
		retval = offsets.gather(def.Input(2))
	default:
		retval = 0
	}
	retval &= bitfieldSizeMask(vn.Size())
	offsets[vn] = retval
	return retval
}

// findSpacebaseInput returns the input Varnode holding the base register of the
// given spacebase-kind space (the stack pointer for the stack space).
// C++ parity: funcdata.cc Funcdata::findSpacebaseInput (L291).
func (fd *Funcdata) findSpacebaseInput(id *address.Space) *Varnode {
	if fd == nil || id == nil || id.NumSpacebase() == 0 {
		return nil
	}
	point := id.GetSpacebase(0)
	if point.Space == nil || point.Size == 0 {
		return nil
	}
	return fd.FindVarnodeInput(point.Size, address.Address{Space: point.Space, Offset: point.Offset})
}

// openRangeHint is the subset of a C++ RangeHint that gatherOpen produces:
// always RangeHint::open, always flags==0, with the element data-type and the
// minimum guaranteed array index.
// C++ parity: varmap.cc MapState::gatherOpen -> addRange(...,RangeHint::open,minItems).
//
// minItems mirrors RangeHint::highind. It is recorded but not yet consumed:
// the only readers in C++ are attemptJoin/absorb, which belong to the merge
// loop this port omits.
type openRangeHint struct {
	start    uint64   // Byte offset within the space
	sstart   int64    // Signed form of start
	elem     Datatype // Data-type of a single element
	minItems int      // Biggest guaranteed index (highind)
}

// gatherOpen turns every pointer reference into the scope's space into an open
// RangeHint. The element data-type is read from the pointer Varnode: a real
// TYPE_PTR contributes its (array-stripped) pointee, anything else contributes
// nothing and the default unknown type is used.
// C++ parity: varmap.cc MapState::gatherOpen (L1211) + MapState::addRange (L896).
func (sl *ScopeLocal) gatherOpen(fd *Funcdata) []openRangeHint {
	if sl == nil || fd == nil {
		return nil
	}
	space := sl.SpaceID()
	if space == nil {
		return nil
	}
	spacebase := fd.findSpacebaseInput(space)
	if spacebase == nil {
		return nil // No possible alias
	}
	wordSize := uint64(space.WordSize)
	if wordSize == 0 {
		wordSize = 1
	}
	types := sharedTypeFactory
	defaultType := types.GetBase(1, TYPE_UNKNOWN, "undefined1")

	var hints []openRangeHint
	offsets := make(aliasOffsets)
	for _, ab := range gatherAdditiveBase(spacebase) {
		offset := offsets.gather(ab.base) * wordSize // addressToByte
		var ct Datatype
		if ptr, ok := ab.base.Type().(*Pointer); ok {
			ct = ptr.Pointee()
			for {
				arr, isArray := ct.(*Array)
				if !isArray {
					break
				}
				ct = arr.Element()
			}
		}
		// addRange: a missing or zero-sized data-type falls back to the
		// MapState default (getBase(1,TYPE_UNKNOWN)).
		if ct == nil || ct.Size() == 0 {
			ct = defaultType
		}
		minItems := -1
		if ab.index != nil {
			minItems = 3 // With an index, assume it takes on at least [0,3]
		}
		hints = append(hints, openRangeHint{
			start:    offset,
			sstart:   signExtendSpaceOffset(offset, space),
			elem:     ct,
			minItems: minItems,
		})
	}
	if h := fd.heritage; h != nil {
		for i := range h.loadGuards {
			hints = addGuardHint(hints, &h.loadGuards[i], CPUI_LOAD, space, types)
		}
		for i := range h.storeGuards {
			hints = addGuardHint(hints, &h.storeGuards[i], CPUI_STORE, space, types)
		}
	}
	return hints
}

// addGuardHint adds an open range for an indexed LOAD/STORE whose value set
// analysis found a definite step.
// C++ parity: varmap.cc MapState::addGuard.
func addGuardHint(hints []openRangeHint, guard *LoadGuard, opc OpCode, space *address.Space, types *TypeFactory) []openRangeHint {
	if !guard.IsValid(opc) {
		return hints
	}
	step := guard.Step
	if step == 0 {
		return hints // No definitive sign of array access
	}
	op := guard.Op
	ct := op.Input(1).TypeReadFacing(op)
	if ptr, ok := ct.(*Pointer); ok {
		ct = ptr.Pointee()
		for {
			arr, isArray := ct.(*Array)
			if !isArray {
				break
			}
			ct = arr.Element()
		}
	}
	var outSize int32
	if opc == CPUI_STORE {
		outSize = op.Input(2).Size() // The Varnode being stored
	} else {
		outSize = op.Output().Size() // The Varnode being loaded
	}
	if outSize != step {
		// A field in an array of structures or something more unusual
		if outSize > step || step%outSize != 0 {
			return hints
		}
		step = outSize // Preserve the arrayness with an array of the access size
	}
	if ct.AlignSize() != step {
		if step > 8 {
			return hints // Don't manufacture primitives bigger than 8 bytes
		}
		ct = types.GetBase(step, TYPE_UNKNOWN, "")
	}
	minItems := 3
	if guard.IsRangeLocked() {
		minItems = int((guard.MaximumOffset-guard.MinimumOffset+1)/uint64(step)) - 1
	}
	return append(hints, openRangeHint{
		start:    guard.MinimumOffset,
		sstart:   signExtendSpaceOffset(guard.MinimumOffset, space),
		elem:     ct,
		minItems: minItems,
	})
}

// signExtendSpaceOffset converts a raw space offset into its signed form.
// C++ parity: the sign_extend(byteToAddress(...)) pair in MapState::addRange
// (varmap.cc L904-906); word-size scaling cancels out for byte-addressed
// stacks, which is the only configuration Gosleigh currently loads.
func signExtendSpaceOffset(off uint64, space *address.Space) int64 {
	bits := uint(8)
	if space != nil && space.AddrSize > 0 {
		bits = uint(space.AddrSize) * 8
	}
	if bits >= 64 {
		return int64(off)
	}
	shift := 64 - bits
	return int64(off<<shift) >> shift
}

// coreStackName builds the C++ decompiler-core default name for a stack slot:
// <printNameBase><Space>[X|Y]_<hex offset>, e.g. "aiStack_48" for an int[18] at
// frame offset -0x48 and "uStackX_c" for an undefined4 at +0xc.
//
// Gosleigh's normal stack naming (ScopeLocal.stackLocalName) emulates the Ghidra
// *Java* naming layer, because every scalar frame slot in the goldens arrives
// already named by the Program DB. A decompiler-recovered aggregate is the one
// case where no Java name exists -- the Java stack-frame analysis never created
// a variable for that range -- so the core name is what reaches the listing.
// Both spellings appear side by side in the goldens (x64_auto
// array_init_then_sum: local_58 / local_54 / aiStack_48).
//
// C++ parity: varmap.cc ScopeLocal::buildVariableName (L548-581).
func (sl *ScopeLocal) coreStackName(space *address.Space, offset uint64, growsNegative bool, ct Datatype) string {
	start := signExtendSpaceOffset(offset, space)
	if growsNegative {
		start = -start
	}
	prefix := datatypeNameBase(ct)
	spacename := "stack"
	if space != nil && space.Name != "" {
		spacename = space.Name
	}
	spacename = string(spacename[0]-32) + spacename[1:] // toupper on the first byte
	marker := ""
	if start <= 0 {
		marker = "X" // Local stack space allocated by the caller
		start = -start
	} else if ext := sl.ext(); ext != nil && ext.minParamOffset < ext.maxParamOffset {
		if (growsNegative && offset < ext.minParamOffset) || (!growsNegative && offset > ext.maxParamOffset) {
			marker = "Y" // Unusual region of stack
		}
	}
	return fmt.Sprintf("%s%s%s_%x", prefix, spacename, marker, uint64(start))
}

// addrTiedName is the default name of an address-tied, non-persistent
// variable: inside the function's local stack range the frame-relative
// "<prefix>Stack[X]_<hex>" form, elsewhere the raw "<prefix><Space><addr>"
// form ("uStack00000004" for a callee-owned argument slot).
// C++ parity: ScopeLocal::buildVariableName falling back to the
// ScopeInternal::buildVariableName addrtied branch.
func (sl *ScopeLocal) addrTiedName(addr address.Address, ct Datatype) string {
	growsNegative := true
	if e := sl.ext(); e != nil {
		growsNegative = e.stackGrows
	}
	if sl.SpaceID() == addr.Space && (sl.model == nil || sl.model.InLocalRange(addr.Offset)) {
		return sl.coreStackName(addr.Space, addr.Offset, growsNegative, ct)
	}
	spacename := addr.Space.Name
	spacename = string(spacename[0]-32) + spacename[1:] // toupper on the first byte
	ws := uint64(addr.Space.WordSize)
	if ws == 0 {
		ws = 1
	}
	return fmt.Sprintf("%s%s%0*x", datatypeNameBase(ct), spacename, 2*addr.Space.AddrSize, addr.Offset/ws)
}

// addrTiedLinkName names a symbol linkSymbols created at address-tied
// storage: a host name recorded at exactly that address wins over the
// default storage name. C++ parity: ScopeLocal::
// recoverNameRecommendationsForSymbols (invalid use point: the Symbol must
// start at the recommendation's address and be address tied).
func (sl *ScopeLocal) addrTiedLinkName(addr address.Address, ct Datatype) string {
	if addr.Space == sl.SpaceID() {
		if n := sl.ext().hostLocals[addr.Offset]; n != "" {
			return n
		}
	}
	return sl.addrTiedName(addr, ct)
}

// datatypeNameBase is the name-prefix a data-type contributes to a default
// variable name: the first letter of its name, with pointers and arrays
// prepending 'p' / 'a' and recursing.
// C++ parity: type.hh Datatype::printNameBase (L285), TypePointer::printNameBase
// (L473), TypeArray::printNameBase (L508).
func datatypeNameBase(dt Datatype) string {
	switch typed := dt.(type) {
	case nil:
		return ""
	case *Pointer:
		return "p" + datatypeNameBase(typed.Pointee())
	case *Array:
		return "a" + datatypeNameBase(typed.Element())
	case *Code:
		// A prototype-less code type is Ghidra's "code"; any other code type
		// contributes its own name (none when unnamed).
		name := typed.Name()
		if name == "" && !typed.HasPrototype() {
			name = bareCodeName(typed)
		}
		if name == "" {
			return ""
		}
		return name[:1]
	}
	// Every core type has a name; an unnamed Gosleigh base type takes the
	// name it prints with (undefined1 -> 'u').
	name := baseTypeName(dt)
	if name == "" {
		return ""
	}
	return name[:1]
}

// aliasChecker decides whether a stack location may be reached through a
// pointer into the frame: every local at or beyond the shallowest local whose
// address is taken counts as aliased.
// C++ parity: varmap.cc AliasChecker (deriveBoundaries, gatherInternal,
// hasLocalAlias). The stack is assumed to grow negative (direction 1).
type aliasChecker struct {
	fd            *Funcdata
	space         *address.Space
	calculated    bool
	localBoundary uint64
	aliasBoundary uint64
	localExtreme  uint64
}

// newAliasChecker sets up the boundaries; the pointers are gathered on the
// first query. C++ parity: AliasChecker::gather (defer=true).
func newAliasChecker(fd *Funcdata, spc *address.Space) *aliasChecker {
	a := &aliasChecker{fd: fd, space: spc, localExtreme: ^uint64(0), localBoundary: 0x1000000}
	if fp := fd.GetFuncProto(); fp != nil && fp.Model() != nil {
		m := fp.Model()
		params := m.ParamRanges()
		if len(m.LocalRanges) > 0 && len(params) > 0 {
			a.localBoundary = params[len(params)-1][1]
		}
	}
	return a
}

// C++ parity: AliasChecker::gatherInternal.
func (a *aliasChecker) gatherInternal() {
	a.calculated = true
	a.aliasBoundary = a.localExtreme
	spacebase := a.fd.findSpacebaseInput(a.space)
	if spacebase == nil {
		return
	}
	wordSize := uint64(a.space.WordSize)
	if wordSize == 0 {
		wordSize = 1
	}
	offsets := make(aliasOffsets)
	for _, ab := range gatherAdditiveBase(spacebase) {
		offset := offsets.gather(ab.base) * wordSize
		if offset < a.localBoundary {
			continue // parameter reference
		}
		if offset < a.aliasBoundary {
			a.aliasBoundary = offset
		}
	}
}

// hasLocalAlias reports whether vn looks reachable through a frame pointer.
// C++ parity: AliasChecker::hasLocalAlias.
func (a *aliasChecker) hasLocalAlias(vn *Varnode) bool {
	if vn == nil || a.space == nil {
		return false
	}
	if !a.calculated {
		a.gatherInternal()
	}
	if vn.Space() != a.space {
		return false
	}
	return vn.Offset() >= a.aliasBoundary
}
