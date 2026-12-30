package decomp

import (
	"fmt"
	"strings"

	"github.com/knewstimek/gosleigh/pkg/address"
	"github.com/knewstimek/gosleigh/pkg/bridge"
	"github.com/knewstimek/gosleigh/pkg/pcode"
	"github.com/knewstimek/gosleigh/pkg/sla"
)

// Query selects a view and a zero-based window within its matching rows.
// Opcode is an optional exact p-code mnemonic for pcode and dataflow.
type Query struct {
	View   string
	Opcode string
	Offset int
	Limit  int
}

// Inspection contains a detached snapshot. Next is zero at the end.
// Summary is populated only in the summary view.
type Inspection struct {
	Summary     Summary
	Blocks      []Block
	Operations  []Operation
	Total, Next int
	Warnings    []string
}

// Summary counts static sites. DirectTargets lists up to 16 distinct callees.
type Summary struct {
	Instructions, Blocks, Edges, Branches, Calls, IndirectCalls, Loads, Stores, Returns int
	DirectTargets                                                                       []uint64
}

// Block IDs are local to one function. Successors retain CFG edge order.
type Block struct {
	ID          int
	Start, Last uint64
	Successors  []int
}

// Operation values use byte widths. In dataflow, the same #ID denotes
// the same SSA value within this function. Unresolved reads have no ID.
type Operation struct {
	Address        uint64
	Block          int
	Opcode, Output string
	Inputs         []string
}

// Inspect returns summary, cfg, pcode or initial SSA dataflow without printing C.
func (p *Program) Inspect(fn Function, q Query) (*Inspection, error) {
	q.View = strings.ToLower(strings.TrimSpace(q.View))
	q.Opcode = strings.ToUpper(strings.TrimSpace(q.Opcode))
	if q.View == "summary" && q.Offset != 0 {
		return nil, fmt.Errorf("summary has a single row")
	}
	switch q.View {
	case "summary", "cfg":
		if q.Opcode != "" {
			return nil, fmt.Errorf("opcode requires pcode or dataflow")
		}
	case "pcode", "dataflow":
		if q.Opcode != "" {
			found := false
			for code := pcode.OpCode(1); code < pcode.CPUI_MAX; code++ {
				if code.String() == q.Opcode {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("unknown p-code opcode %q", q.Opcode)
			}
		}
	default:
		return nil, fmt.Errorf("view must be summary, cfg, pcode or dataflow")
	}
	if q.Offset < 0 || q.Limit < 0 {
		return nil, fmt.Errorf("negative inspection window")
	}
	if q.Limit == 0 {
		q.Limit = 512
	}
	out := new(Inspection)
	_, err := p.run(fn, func(engine *sla.Engine, b *bridge.Result) {
		out.collect(engine, b, q)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (out *Inspection) take(q Query) bool {
	i := out.Total
	out.Total++
	if i < q.Offset {
		return false
	}
	if i-q.Offset >= q.Limit {
		if out.Next == 0 {
			out.Next = i
		}
		return false
	}
	return true
}

func (out *Inspection) collect(engine *sla.Engine, b *bridge.Result, q Query) {
	fd, g := b.Funcdata, b.Graph
	if q.View == "dataflow" {
		fd.OpHeritage()
	}
	out.Warnings = append(append([]string(nil), b.Warnings...), fd.AnalysisWarnings()...)
	var regs map[string]string
	if q.View == "pcode" || q.View == "dataflow" {
		regs = engine.RegisterNamesByLocation()
	}
	if q.View == "pcode" {
		for _, ins := range b.Instructions {
			for _, op := range ins.Ops {
				code := op.OpCode.String()
				if (q.Opcode != "" && q.Opcode != code) || !out.take(q) {
					continue
				}
				row := Operation{Address: ins.Address.Offset, Block: -1, Opcode: code}
				if v := op.Output; v != nil {
					row.Output = storage(regs, v.Space, v.Offset, int32(v.Size))
				}
				for _, v := range op.Inputs {
					row.Inputs = append(row.Inputs, storage(regs, v.Space, v.Offset, int32(v.Size)))
				}
				out.Operations = append(out.Operations, row)
			}
		}
		return
	}
	seen := map[uint64]bool{}
	for i := 0; i < g.GetSize(); i++ {
		bl := g.GetBlock(i)
		bb := bl.Concrete().(*pcode.BlockBasic)
		if q.View == "summary" {
			out.Summary.Edges += bl.SizeOut()
		}
		if q.View == "cfg" {
			if !out.take(q) {
				continue
			}
			row := Block{ID: int(bl.Index()), Successors: make([]int, 0, bl.SizeOut())}
			if first := bb.FirstOp(); first != nil {
				row.Start = first.Addr().Offset
				row.Last = bb.LastOp().Addr().Offset
			}
			for j := 0; j < bl.SizeOut(); j++ {
				row.Successors = append(row.Successors, int(bl.OutEdge(j).Point.Index()))
			}
			out.Blocks = append(out.Blocks, row)
			continue
		}
		for _, op := range bb.Ops() {
			if op.IsDead() {
				continue
			}
			if q.View == "summary" {
				switch op.Code() {
				case pcode.CPUI_CBRANCH:
					out.Summary.Branches++
				case pcode.CPUI_CALL:
					out.Summary.Calls++
					if op.NumInput() > 0 && len(seen) < 16 {
						if to := op.Input(0); to != nil && !to.IsConstant() && !to.Addr().IsInvalid() && !seen[to.Offset()] {
							seen[to.Offset()] = true
							out.Summary.DirectTargets = append(out.Summary.DirectTargets, to.Offset())
						}
					}
				case pcode.CPUI_CALLIND:
					out.Summary.Calls++
					out.Summary.IndirectCalls++
				case pcode.CPUI_LOAD:
					out.Summary.Loads++
				case pcode.CPUI_STORE:
					out.Summary.Stores++
				case pcode.CPUI_RETURN:
					out.Summary.Returns++
				}
				continue
			}
			code := op.Code().String()
			if (q.Opcode != "" && q.Opcode != code) || !out.take(q) {
				continue
			}
			row := Operation{Address: op.Addr().Offset, Block: int(bl.Index()), Opcode: code}
			if op.Output() != nil {
				row.Output = value(regs, op.Output())
			}
			for j := 0; j < op.NumInput(); j++ {
				row.Inputs = append(row.Inputs, value(regs, op.Input(j)))
			}
			out.Operations = append(out.Operations, row)
		}
	}
	if q.View == "summary" {
		out.Summary.Instructions = len(b.Instructions)
		out.Summary.Blocks = g.GetSize()
		out.Total = 1
	}
}

func storage(regs map[string]string, sp *address.Space, off uint64, size int32) string {
	if sp == nil {
		return "?"
	}
	if sp.IsConstant() {
		return fmt.Sprintf("%#x:%d", off, size)
	}
	if name := regs[fmt.Sprintf("%d:%d:%d", sp.Index, off, size)]; name != "" {
		return fmt.Sprintf("%s:%d", name, size)
	}
	return fmt.Sprintf("%s[%#x]:%d", sp.Name, off, size)
}

func value(regs map[string]string, v *pcode.Varnode) string {
	if v == nil {
		return "?"
	}
	s := storage(regs, v.Space(), v.Offset(), v.Size())
	if v.IsConstant() || v.IsAnnotation() {
		return s
	}
	if v.IsFree() {
		return s + "?"
	}
	return fmt.Sprintf("%s#%d", s, v.CreateIndex())
}
