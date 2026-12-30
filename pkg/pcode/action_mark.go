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

import "slices"

const (
	defaultMaxImpliedRef      = 2
	defaultMaxTermDuplication = 2
)

func markVarnodeExplicit(vn *Varnode) {
	if vn == nil {
		return
	}
	vn.SetExplicit()
	if high := vn.High(); high != nil {
		high.SetExplicit()
	}
}

type explicitStackElement struct {
	vn       *Varnode
	slot     int
	slotback int
}

func newExplicitStackElement(vn *Varnode) explicitStackElement {
	elem := explicitStackElement{vn: vn}
	if vn == nil || !vn.IsWritten() || vn.Def() == nil {
		return elem
	}
	switch vn.Def().Code() {
	case CPUI_LOAD:
		elem.slot = 1
		elem.slotback = 2
	case CPUI_PTRADD:
		elem.slotback = 1
	case CPUI_SEGMENTOP:
		elem.slot = 2
		elem.slotback = 3
	default:
		elem.slotback = vn.Def().NumInput()
	}
	return elem
}

// ActionMarkExplicit identifies varnodes that must remain visible in the final
// syntax tree.
// C++ parity: coreaction.cc ActionMarkExplicit::apply (simplified)
type ActionMarkExplicit struct {
	ActionBase
}

var _ Action = (*ActionMarkExplicit)(nil)

func NewActionMarkExplicit(group string) *ActionMarkExplicit {
	act := &ActionMarkExplicit{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "markexplicit", group)
	return act
}

func (a *ActionMarkExplicit) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMarkExplicit(a.GetGroup())
}

// markExplicitBase decides whether vn must print as its own variable: -1 if
// explicit (-2 if explicit with special printing), else its reader count.
// C++ parity: ActionMarkExplicit::baseExplicit.
func markExplicitBase(vn *Varnode, maxref int) int {
	def := vn.Def()
	if def == nil || def.IsMarker() {
		return -1
	}
	if def.IsCall() {
		if def.Code() == CPUI_NEW && def.NumInput() == 1 {
			return -2 // explicit, but may need special printing
		}
		return -1
	}
	if high := vn.High(); high != nil && high.NumInstances() > 1 {
		return -1 // must not be merged at all
	}
	switch {
	case vn.IsAddrTied(): // pointers may reference it
		if def.Code() == CPUI_SUBPIECE {
			if vin := def.Input(0); vin.IsAddrTied() && uint64(vn.Overlap(vin)) == def.Input(1).Offset() {
				return -1 // a copymarker, not printed
			}
		}
		useOp := vn.LoneDescend()
		if useOp == nil {
			return -1
		}
		switch useOp.Code() {
		case CPUI_INT_ZEXT:
			if vnout := useOp.Output(); !vnout.IsAddrTied() || vnout.Contains(vn) != 0 {
				return -1
			}
		case CPUI_PIECE:
			rootVn := pieceFindRoot(vn)
			if rootVn == vn {
				return -1
			}
			if rootVn.Def().addlFlags&PcodeOpConcatRoot != 0 {
				// Pieced into a structure: every such PIECE is explicit, the
				// internal ones are hidden.
				return -1
			}
		default:
			return -1
		}
	case vn.IsMapped():
		// Not address tied but mapped: a first-use or dynamic mapping.
		return -1
	case vn.IsProtoPartial():
		return -1 // pieced into a structure
	case def.Code() == CPUI_PIECE && def.Input(0).IsProtoPartial():
		return -1 // the base of a structure-building PIECE
	}
	if vn.HasNoDescend() {
		return -1
	}
	if def.Code() == CPUI_INSERT {
		if storeOp := def.Output().LoneDescend(); storeOp == nil || storeOp.Code() != CPUI_STORE {
			return -1 // explicit unless immediately stored
		}
	}
	if def.Code() == CPUI_PTRSUB { // a dereference of a constant/input spacebase is always implied
		if basevn := def.Input(0); basevn.IsSpaceBase() && (basevn.IsConstant() || basevn.IsInput()) {
			maxref = 1000000
		}
	}
	descCount := 0
	for _, op := range vn.DescendIter() {
		if op.IsMarker() {
			return -1
		}
		descCount++
		if descCount > maxref {
			return -1
		}
	}
	return descCount
}

// pieceFindRoot follows vn up through the PIECE ops that place it at its own
// storage, returning the root of its CONCAT tree.
// C++ parity: PieceNode::findRoot.
func pieceFindRoot(vn *Varnode) *Varnode {
	for vn.IsProtoPartial() || vn.IsAddrTied() {
		var pieceOp *PcodeOp
		for _, op := range vn.DescendIter() {
			if op.Code() != CPUI_PIECE {
				continue
			}
			slot := op.GetSlot(vn)
			addr := op.Output().Addr()
			if addr.Space.BigEndian == (slot == 1) {
				addr.Offset += uint64(op.Input(1 - slot).Size())
			}
			if addr != vn.Addr() {
				continue
			}
			// C++ takes any non-zero compareOrder as "earlier".
			if pieceOp == nil || opCompareOrder(op, pieceOp) != 0 {
				pieceOp = op
			}
		}
		if pieceOp == nil {
			break
		}
		vn = pieceOp.Output()
	}
	return vn
}

// opCompareOrder orders two ops by control flow: -1 if a comes first, 1 if
// b does, 0 if neither block dominates the other.
// C++ parity: PcodeOp::compareOrder.
func opCompareOrder(a, b *PcodeOp) int {
	if a.Parent() == b.Parent() {
		if opBlockUIndex(a) < opBlockUIndex(b) {
			return -1
		}
		return 1
	}
	common := FindCommonBlock(&a.Parent().FlowBlock, &b.Parent().FlowBlock)
	switch common {
	case &a.Parent().FlowBlock:
		return -1
	case &b.Parent().FlowBlock:
		return 1
	}
	return 0
}

func markExplicitMultipleInteraction(multlist []*Varnode) int {
	purge := make(map[*Varnode]struct{})
	for _, vn := range multlist {
		if vn == nil || vn.Def() == nil {
			continue
		}
		op := vn.Def()
		opc := op.Code()
		if !(op.IsBoolOutput() || opc == CPUI_INT_ZEXT || opc == CPUI_INT_SEXT || opc == CPUI_PTRADD) {
			continue
		}
		maxparam := 2
		if op.NumInput() < maxparam {
			maxparam = op.NumInput()
		}
		for i := 0; i < maxparam; i++ {
			topvn := op.Input(i)
			if topvn == nil || !topvn.IsMark() {
				continue
			}
			if topvn.IsWritten() && topvn.Def() != nil && topvn.Def().IsBoolOutput() {
				continue
			}
			if opc == CPUI_PTRADD {
				if topvn.Def() != nil && topvn.Def().Code() == CPUI_PTRADD {
					purge[topvn] = struct{}{}
				}
				continue
			}
			purge[topvn] = struct{}{}
		}
	}
	for vn := range purge {
		markVarnodeExplicit(vn)
		vn.ClearImplied()
		if high := vn.High(); high != nil {
			high.ClearImplied()
		}
		vn.ClearMark()
	}
	return len(purge)
}

func markExplicitProcessMultiplier(vn *Varnode, max int) {
	opstack := []explicitStackElement{newExplicitStackElement(vn)}
	finalCount := 0
	for len(opstack) != 0 {
		cur := &opstack[len(opstack)-1]
		vncur := cur.vn
		isTerm := vncur == nil || vncur.IsExplicit() || !vncur.IsWritten() || vncur.Def() == nil
		if isTerm || cur.slotback <= cur.slot {
			if isTerm && vncur != nil && !vncur.IsSpaceBase() {
				finalCount++
			}
			if finalCount > max {
				markVarnodeExplicit(vn)
				vn.ClearImplied()
				if high := vn.High(); high != nil {
					high.ClearImplied()
				}
				return
			}
			opstack = opstack[:len(opstack)-1]
			continue
		}
		op := vncur.Def()
		newvn := op.Input(cur.slot)
		cur.slot++
		if newvn != nil && newvn.IsMark() {
			markVarnodeExplicit(vn)
			vn.ClearImplied()
			if high := vn.High(); high != nil {
				high.ClearImplied()
			}
		}
		opstack = append(opstack, newExplicitStackElement(newvn))
	}
}

func markExplicitCheckNewToConstructor(vn *Varnode) {
	if vn == nil || vn.Def() == nil {
		return
	}
	op := vn.Def()
	bb := op.Parent()
	if bb == nil {
		return
	}
	var firstUse *PcodeOp
	for _, desc := range vn.DescendIter() {
		if desc == nil || desc.Parent() != bb {
			continue
		}
		if firstUse == nil || SeqNumLess(desc.Seq(), firstUse.Seq()) {
			firstUse = desc
		}
	}
	if firstUse == nil || !firstUse.IsCall() || firstUse.Output() != nil || firstUse.NumInput() < 2 {
		return
	}
	if firstUse.Input(1) != vn {
		return
	}
	firstUse.SetAdditionalFlag(PcodeOpSpecialPrint)
	op.SetFlag(PcodeOpNonPrinting)
}

func (a *ActionMarkExplicit) Apply(data *Funcdata) int {
	multlist := make([]*Varnode, 0)
	marked := make(map[*HighVariable]bool)
	for vn := range data.GetVarnodeBank().byLocation {
		if vn == nil || vn.IsFree() {
			continue
		}
		descCount := markExplicitBase(vn, defaultMaxImpliedRef)
		if descCount < 0 {
			vn.SetExplicit()
			if h := vn.High(); h != nil && h.NumInstances() > 1 && !marked[h] {
				h.SetExplicit()
				marked[h] = true
			}
			if descCount < -1 {
				markExplicitCheckNewToConstructor(vn)
			}
			continue
		}
		if descCount > 1 {
			vn.SetMark()
			multlist = append(multlist, vn)
		}
	}
	markExplicitMultipleInteraction(multlist)
	for _, vn := range multlist {
		if vn.IsMark() {
			markExplicitProcessMultiplier(vn, defaultMaxTermDuplication)
		}
	}
	for _, vn := range multlist {
		vn.ClearMark()
	}
	return 0
}

type descTreeElement struct {
	vn   *Varnode
	desc []*PcodeOp
	idx  int
}

func newDescTreeElement(vn *Varnode) descTreeElement {
	elem := descTreeElement{vn: vn}
	if vn != nil {
		elem.desc = vn.DescendIter()
	}
	return elem
}

// ActionMarkImplied marks expression-only varnodes as implied when their
// propagated cover remains safe.
// C++ parity: coreaction.cc ActionMarkImplied::apply (simplified)
type ActionMarkImplied struct {
	ActionBase
}

var _ Action = (*ActionMarkImplied)(nil)

func NewActionMarkImplied(group string) *ActionMarkImplied {
	act := &ActionMarkImplied{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "markimplied", group)
	return act
}

func (a *ActionMarkImplied) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMarkImplied(a.GetGroup())
}

// markImpliedPossibleAliasStep is false only when one Varnode is the other
// plus a constant. C++ parity: ActionMarkImplied::isPossibleAliasStep.
func markImpliedPossibleAliasStep(vn1, vn2 *Varnode) bool {
	vars := [2]*Varnode{vn1, vn2}
	for i := 0; i < 2; i++ {
		vncur := vars[i]
		if !vncur.IsWritten() {
			continue
		}
		op := vncur.Def()
		switch op.Code() {
		case CPUI_INT_ADD, CPUI_PTRSUB, CPUI_PTRADD, CPUI_INT_XOR:
		default:
			continue
		}
		if vars[1-i] != op.Input(0) {
			continue
		}
		if op.Input(1).IsConstant() {
			return false
		}
	}
	return true
}

// markImpliedPossibleAlias is false only when the two Varnodes provably hold
// different values. C++ parity: ActionMarkImplied::isPossibleAlias.
func markImpliedPossibleAlias(vn1, vn2 *Varnode, depth int) bool {
	if vn1 == vn2 {
		return true // definite alias
	}
	if !vn1.IsWritten() || !vn2.IsWritten() {
		if vn1.IsConstant() && vn2.IsConstant() {
			return vn1.Offset() == vn2.Offset()
		}
		return markImpliedPossibleAliasStep(vn1, vn2)
	}
	if !markImpliedPossibleAliasStep(vn1, vn2) {
		return false
	}
	op1, op2 := vn1.Def(), vn2.Def()
	opc1, opc2 := op1.Code(), op2.Code()
	mult1, mult2 := uint64(1), uint64(1)
	if opc1 == CPUI_PTRSUB {
		opc1 = CPUI_INT_ADD
	} else if opc1 == CPUI_PTRADD {
		opc1 = CPUI_INT_ADD
		mult1 = op1.Input(2).Offset()
	}
	if opc2 == CPUI_PTRSUB {
		opc2 = CPUI_INT_ADD
	} else if opc2 == CPUI_PTRADD {
		opc2 = CPUI_INT_ADD
		mult2 = op2.Input(2).Offset()
	}
	if opc1 != opc2 || depth == 0 {
		return true
	}
	depth--
	switch opc1 {
	case CPUI_COPY, CPUI_INT_ZEXT, CPUI_INT_SEXT, CPUI_INT_2COMP, CPUI_INT_NEGATE:
		return markImpliedPossibleAlias(op1.Input(0), op2.Input(0), depth)
	case CPUI_INT_ADD:
		cvn1, cvn2 := op1.Input(1), op2.Input(1)
		if cvn1.IsConstant() && cvn2.IsConstant() {
			if mult1*cvn1.Offset() == mult2*cvn2.Offset() {
				return markImpliedPossibleAlias(op1.Input(0), op2.Input(0), depth)
			}
			return !functionalEquality(op1.Input(0), op2.Input(0))
		}
		if mult1 != mult2 {
			return true
		}
		switch {
		case functionalEquality(op1.Input(0), op2.Input(0)):
			return markImpliedPossibleAlias(op1.Input(1), op2.Input(1), depth)
		case functionalEquality(op1.Input(1), op2.Input(1)):
			return markImpliedPossibleAlias(op1.Input(0), op2.Input(0), depth)
		case functionalEquality(op1.Input(0), op2.Input(1)):
			return markImpliedPossibleAlias(op1.Input(1), op2.Input(0), depth)
		case functionalEquality(op1.Input(1), op2.Input(0)):
			return markImpliedPossibleAlias(op1.Input(0), op2.Input(1), depth)
		}
	}
	return true
}

func markImpliedCheckCover(data *Funcdata, vn *Varnode, stores map[int32][]*PcodeOp, calls map[int32][]uint64) bool {
	if vn == nil || vn.Def() == nil {
		return false
	}
	op := vn.Def()
	high := vn.High()
	if high == nil {
		return false
	}
	// C++ checkImpliedCover tests the Varnode's own cover.
	cov := vnGetCover(vn)
	if cov == nil {
		return false
	}
	if op.Code() == CPUI_LOAD {
		for index, cb := range cov.entries {
			for _, storeOp := range stores[index] {
				// C++ parity: coreaction.cc checkImpliedCover uses
				// vn->getCover()->contain(storeop,2). Cover::contain with max==2
				// requires INTERIOR containment (boundary()==0): a STORE sitting
				// exactly on the LOAD's def or last-use boundary does not count as
				// "crossing". Boundary-inclusive containment would wrongly force
				// e.g. the *param_2 LOAD in "*param_1 = *param_2" to stay explicit.
				if !cb.Contain(storeOp) || cb.Boundary(storeOp) != 0 {
					continue
				}
				if storeOp.NumInput() < 3 || op.NumInput() < 2 {
					continue
				}
				if storeOp.Input(0) == nil || op.Input(0) == nil {
					continue
				}
				if storeOp.Input(0).Offset() == op.Input(0).Offset() {
					// C++ parity: isPossibleAlias(...) -> return false. If the LOAD
					// and STORE pointers may hold the same value, the loaded value
					// can change across the STORE, so the LOAD must stay explicit.
					if markImpliedPossibleAlias(storeOp.Input(1), op.Input(1), 2) {
						return false
					}
				}
			}
		}
	}
	for i := 0; i < op.NumInput(); i++ {
		defvn := op.Input(i)
		if defvn == nil || defvn.IsConstant() {
			continue
		}
		itResult := NewMerge(data).inflateTest(defvn, high)
		if itResult {
			return false
		}
	}
	// The guard is op->isCall() (CALL, CALLIND and CALLOTHER outputs), but
	// the crossing test only looks at the sites with call specs (CALL and
	// CALLIND): a LOAD may be folded across a CALLOTHER such as UNLOCK().
	// C++ parity: ActionMarkImplied::checkImpliedCover (data.numCalls()).
	if op.IsCall() || op.Code() == CPUI_LOAD {
		for idx, cb := range cov.entries {
			if callWithin(calls[idx], cb) {
				return false
			}
		}
	}
	return true
}

// Call positions are positive. Neither endpoint counts as a crossing.
func callWithin(positions []uint64, cb *CoverBlock) bool {
	if len(positions) == 0 || cb.Empty() {
		return false
	}
	lo, hi := getOpUIndex(cb.start), getOpUIndex(cb.stop)
	if lo > hi {
		return positions[0] < hi || positions[len(positions)-1] > lo
	}
	if lo == hi {
		return false
	}
	i, _ := slices.BinarySearch(positions, lo+1)
	return i < len(positions) && positions[i] < hi
}

func (a *ActionMarkImplied) Apply(data *Funcdata) int {
	calls := make(map[int32][]uint64)
	for i, n := 0, data.NumCalls(); i < n; i++ {
		if fc := data.GetCallSpecs(i); fc != nil && fc.op != nil && !fc.op.IsDead() && fc.op.Parent() != nil {
			idx := fc.op.Parent().Index()
			calls[idx] = append(calls[idx], getOpUIndex(fc.op))
		}
	}
	for _, positions := range calls {
		slices.Sort(positions)
	}
	merge := NewMerge(data)
	// This pass changes variable flags, not the set of live stores.
	stores := make(map[int32][]*PcodeOp)
	for _, chunk := range data.GetPcodeOpBank().sorted.chunks {
		for _, op := range chunk {
			if op != nil && !op.IsDead() && op.Code() == CPUI_STORE && op.Parent() != nil {
				i := op.Parent().Index()
				stores[i] = append(stores[i], op)
			}
		}
	}
	for vn := range data.GetVarnodeBank().byLocation {
		if vn == nil || vn.IsFree() || vn.IsExplicit() || vn.IsImplied() {
			continue
		}
		stack := []descTreeElement{newDescTreeElement(vn)}
		for len(stack) != 0 {
			top := &stack[len(stack)-1]
			vncur := top.vn
			if top.idx >= len(top.desc) {
				checkResult := markImpliedCheckCover(data, vncur, stores, calls)
				if !checkResult {
					markVarnodeExplicit(vncur)
				} else {
					merge.markImplied(vncur)
				}
				stack = stack[:len(stack)-1]
				continue
			}
			outvn := top.desc[top.idx].Output()
			top.idx++
			if outvn == nil || outvn.IsExplicit() || outvn.IsImplied() {
				continue
			}
			stack = append(stack, newDescTreeElement(outvn))
		}
	}
	return 0
}
