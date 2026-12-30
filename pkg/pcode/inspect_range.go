package pcode

// ConstantOutput evaluates an operation with literal operands, without rewriting it.
func (op *PcodeOp) ConstantOutput() (uint64, bool) {
	if op == nil || op.Output() == nil || op.Output().Size() < 1 || op.Output().Size() > 8 {
		return 0, false
	}
	for _, v := range op.inputs {
		if v == nil || v.Size() < 1 || v.Size() > 8 {
			return 0, false
		}
	}
	if op.Code() == CPUI_COPY && len(op.inputs) == 1 && op.inputs[0].IsConstant() {
		return op.inputs[0].Offset() & maskForSize(op.Output().Size()), true
	}
	x, ok := evalConstOp(op)
	return x & maskForSize(op.Output().Size()), ok
}

// EstimateUnsignedRange returns an inclusive, non-wrapping approximation
// for one SSA definition. A false result means no useful bound was found.
// Run on a private, idle graph: the solver temporarily marks its inputs.
func (v *Varnode) EstimateUnsignedRange() (low, high uint64, step int, ok bool) {
	if v == nil || !v.IsWritten() {
		return
	}
	// The general solver expects a fully connected integer slice.
	seen := map[*Varnode]bool{v: true}
	todo := []*Varnode{v}
	for i := 0; i < len(todo); i++ {
		n := todo[i]
		if n.IsMark() || n.valueSet != nil || n.IsAnnotation() || n.Size() < 1 || n.Size() > 8 {
			return
		}
		if !n.IsWritten() {
			if n.IsConstant() && n.LoneDescend() == nil {
				return
			}
			continue
		}
		op := n.Def()
		if op == nil || op.Parent() == nil || op.IsDead() {
			return
		}
		switch op.Code() {
		case CPUI_LOAD, CPUI_CALL, CPUI_CALLIND, CPUI_CALLOTHER:
			continue
		case CPUI_COPY, CPUI_INT_ZEXT, CPUI_INT_SEXT, CPUI_INT_NEGATE, CPUI_INT_2COMP,
			CPUI_INT_ADD, CPUI_INT_MULT, CPUI_INT_LEFT, CPUI_INT_RIGHT, CPUI_INT_SRIGHT,
			CPUI_SUBPIECE, CPUI_MULTIEQUAL, CPUI_INT_EQUAL, CPUI_INT_NOTEQUAL,
			CPUI_INT_LESS, CPUI_INT_LESSEQUAL, CPUI_INT_SLESS, CPUI_INT_SLESSEQUAL:
		default:
			return
		}
		for _, in := range op.inputs {
			if in == nil {
				return
			}
			if !seen[in] {
				if len(todo) >= 1024 {
					return
				}
				seen[in] = true
				todo = append(todo, in)
			}
		}
	}
	solver := newValueSetSolver()
	defer func() {
		for _, node := range solver.valueNodes {
			node.vn.valueSet = nil
			node.vn.ClearMark()
		}
	}()
	solver.establishValueSets([]*Varnode{v}, nil, nil, false)
	solver.solve(10000, newValueSetWidenerFull())
	if solver.numIterations > solver.maxIterations || v.valueSet == nil || v.valueSet.typeCode != 0 {
		return
	}
	r := v.valueSet.rng
	if r.isEmpty() || r.isFull() || r.getStep() < 1 || r.getMask() != maskForSize(v.Size()) || r.getMax() < r.getMin() {
		return
	}
	return r.getMin(), r.getMax(), r.getStep(), true
}
