package decomp

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/knewstimek/gosleigh/pkg/pcode"
)

// FlowInfo describes one operation. References count operand slots.
// A nil Bounds means the width or value is not supported.
type FlowInfo struct {
	Expression string
	References int
	Bounds     *Bounds
	Link       *Link
}

// Bounds are inclusive unsigned estimates, not path feasibility results.
type Bounds struct {
	Bits                        int
	NZMask, KnownZero, Min, Max uint64
	Step                        int
	Source                      string
}

// Link describes a recovered call or return. Missing values are unknown.
type Link struct {
	NoReturn           bool
	Target             *uint64
	Name               string
	Arguments, Returns []string
}

type flowSelector struct {
	kind string
	id   uint32
}

func parseFlow(s string) (flowSelector, error) {
	fields := strings.Fields(strings.ToLower(s))
	if len(fields) == 0 {
		return flowSelector{}, nil
	}
	if len(fields) == 1 && fields[0] == "links" {
		return flowSelector{kind: "links"}, nil
	}
	if len(fields) == 2 {
		switch fields[0] {
		case "def", "uses", "value", "origin":
			if id, e := strconv.ParseUint(strings.TrimPrefix(fields[1], "#"), 10, 32); e == nil {
				return flowSelector{fields[0], uint32(id)}, nil
			}
		}
	}
	return flowSelector{}, fmt.Errorf("dataflow query: def #ID, uses #ID, value #ID, origin #ID or links")
}

// ValidateFlow checks the optional selector before loading a binary.
func (q Query) ValidateFlow() error {
	if q.Flow != "" && !strings.EqualFold(strings.TrimSpace(q.View), "dataflow") {
		return fmt.Errorf("flow selector requires dataflow")
	}
	_, err := parseFlow(q.Flow)
	return err
}

func hasID(v *pcode.Varnode) bool {
	return v != nil && !v.IsConstant() && !v.IsAnnotation() && !v.IsFree()
}

func selectOps(root *pcode.Varnode, s flowSelector) (map[*pcode.PcodeOp]bool, []*pcode.Varnode) {
	ops := make(map[*pcode.PcodeOp]bool)
	if root == nil {
		return ops, nil
	}
	if s.kind == "value" || s.kind == "uses" {
		for _, op := range root.DescendIter() {
			ops[op] = true
		}
		if s.kind == "uses" {
			return ops, nil
		}
	}
	seen := map[*pcode.Varnode]bool{root: true}
	todo := []*pcode.Varnode{root}
	var inputs []*pcode.Varnode
	for i := 0; i < len(todo); i++ {
		v := todo[i]
		op := v.Def()
		if op == nil {
			if v.IsInput() {
				inputs = append(inputs, v)
			}
			continue
		}
		ops[op] = true
		if s.kind != "origin" {
			continue
		}
		for j := 0; j < op.NumInput(); j++ {
			in := op.Input(j)
			if hasID(in) && !seen[in] {
				seen[in] = true
				todo = append(todo, in)
			}
		}
	}
	return ops, inputs
}

// An unresolved jump becomes a call and return at the same instruction.
func unresolvedJumps(fd *pcode.Funcdata) map[uint64]bool {
	jumps := make(map[uint64]bool)
	for i := 0; i < fd.NumCalls(); i++ {
		if fc := fd.GetCallSpecs(i); fc != nil && fc.IsBadJumpTable() && fc.GetOp() != nil {
			jumps[fc.GetOp().Addr().Offset] = true
		}
	}
	return jumps
}

func (out *Inspection) collectFlow(fd *pcode.Funcdata, regs map[string]string, q Query, session *FlowSession) {
	s, _ := parseFlow(q.Flow)
	var selected map[*pcode.PcodeOp]bool
	var inputs []*pcode.Varnode
	var calls map[*pcode.PcodeOp]*pcode.FuncCallSpecs
	var jumps map[uint64]bool
	if s.kind == "links" {
		jumps = unresolvedJumps(fd)
		db := pcode.NewActionDatabase()
		db.BuildUniversalAction(nil)
		db.BuildDefaultGroups()
		a := db.SetCurrent("paramid")
		a.Reset(fd)
		a.Perform(fd)
		calls = make(map[*pcode.PcodeOp]*pcode.FuncCallSpecs)
		for i, n := 0, fd.NumCalls(); i < n; i++ {
			if fc := fd.GetCallSpecs(i); fc != nil {
				calls[fc.GetOp()] = fc
			}
		}
	} else if s.kind != "" {
		selected, inputs = selectOps(session.lookup(s.id), s)
	}
	for _, v := range inputs {
		if q.Opcode != "" && q.Opcode != "INPUT" || !out.take(q) {
			continue
		}
		out.Operations = append(out.Operations, Operation{Address: fd.BaseAddr().Offset, Block: -1, Opcode: "INPUT", Output: value(regs, v), Flow: &FlowInfo{References: v.NumDescend()}})
	}
	graph := fd.GetBasicBlocks()
	for i := 0; i < graph.GetSize(); i++ {
		b := graph.GetBlock(i)
		for _, op := range b.Concrete().(*pcode.BlockBasic).Ops() {
			if op.IsDead() || selected != nil && !selected[op] {
				continue
			}
			if s.kind == "links" {
				if jumps[op.Addr().Offset] || op.HaltType() != 0 {
					continue
				}
				switch op.Code() {
				case pcode.CPUI_CALL, pcode.CPUI_CALLIND, pcode.CPUI_RETURN:
				default:
					continue
				}
			}
			code := op.Code().String()
			if q.Opcode != "" && q.Opcode != code || !out.take(q) {
				continue
			}
			info := &FlowInfo{}
			row := Operation{Address: op.Addr().Offset, Block: int(b.Index()), Opcode: code, Flow: info}
			for j := 0; j < op.NumInput(); j++ {
				row.Inputs = append(row.Inputs, value(regs, op.Input(j)))
			}
			if v := op.Output(); v != nil {
				row.Output = value(regs, v)
				info.References = v.NumDescend()
				if s.kind != "links" {
					info.Expression = expression(regs, v)
					focus := (s.kind == "def" || s.kind == "value" || s.kind == "origin") && v.CreateIndex() == s.id
					info.Bounds = estimate(v, focus)
				}
			}
			if s.kind == "links" {
				l := &Link{}
				info.Link = l
				if fc := calls[op]; fc != nil {
					l.Name = fc.GetName()
					if slot, ok := fc.LockedReturn(); ok && row.Output == "" {
						l.Returns = []string{storage(regs, slot.Addr.Space, slot.Addr.Offset, slot.Size)}
					}
					if addr := fc.GetEntryAddress(); op.Code() == pcode.CPUI_CALL && !addr.IsInvalid() {
						l.Target = &addr.Offset
					}
				}
				// Slot zero is the destination, including the return address on RETURN.
				for j := 1; j < op.NumInput(); j++ {
					x := expression(regs, op.Input(j))
					if op.Code() == pcode.CPUI_RETURN {
						l.Returns = append(l.Returns, x)
					} else {
						l.Arguments = append(l.Arguments, x)
					}
				}
				if row.Output != "" {
					l.Returns = []string{row.Output}
				}
				if fc := calls[op]; fc != nil && fc.IsNoReturn() {
					l.NoReturn = true
					l.Returns = nil
					row.Output = ""
				}
			}
			out.Operations = append(out.Operations, row)
		}
	}
}

func estimate(v *pcode.Varnode, focus bool) *Bounds {
	if !hasID(v) || v.Size() < 1 || v.Size() > 8 {
		return nil
	}
	bits := int(v.Size() * 8)
	mask := uint64(1)<<bits - 1
	nz := v.NZMask() & mask
	r := &Bounds{Bits: bits, NZMask: nz, KnownZero: mask &^ nz, Max: nz, Step: 1, Source: "mask"}
	if n, ok := v.Def().ConstantOutput(); ok {
		r.Min, r.Max, r.NZMask, r.KnownZero, r.Source = n, n, n, mask&^n, "constant"
		return r
	}
	if op := v.Def(); op != nil && op.NumInput() == 2 {
		a, b := op.Input(0), op.Input(1)
		if a != nil && b != nil && a.Size() == v.Size() && (op.Code() == pcode.CPUI_INT_LEFT || op.Code() == pcode.CPUI_INT_RIGHT) {
			k, ok := b.Def().ConstantOutput()
			if b.IsConstant() {
				k, ok = b.Offset(), true
			}
			if ok {
				possible := a.NZMask() & mask
				if op.Code() == pcode.CPUI_INT_LEFT {
					possible = (possible << k) & mask
				} else {
					possible >>= k
				}
				r.NZMask &= possible
				r.Max, r.KnownZero, r.Source = r.NZMask, mask&^r.NZMask, "shift"
			}
		}
		if a != nil && a.IsConstant() {
			a, b = b, a
		}
		if a != nil && b != nil && b.IsConstant() && a.Size() == v.Size() && b.Size() == v.Size() {
			k := b.Offset() & mask
			maxA := a.NZMask() & mask
			switch op.Code() {
			case pcode.CPUI_INT_ADD:
				if maxA <= mask-k {
					r.Min, r.Max, r.Source = k, maxA+k, "add"
				}
			case pcode.CPUI_INT_OR:
				r.Min, r.Source = k, "or"
			}
		}
	}
	if focus {
		if lo, hi, step, ok := v.EstimateUnsignedRange(); ok && lo >= r.Min && hi <= r.Max {
			r.Min, r.Max, r.Step, r.Source = lo, hi, step, "value_set"
		}
	}
	if r.Source == "mask" && nz == mask {
		return nil
	}
	return r
}
