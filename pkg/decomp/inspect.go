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
	Flow   string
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
	UnresolvedJumps                                                                     int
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
	Flow           *FlowInfo
}

// Inspect returns summary, cfg, pcode or initial SSA dataflow without printing C.
func (p *Program) Inspect(fn Function, q Query) (*Inspection, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	if q.InitialFlow() {
		session, err := p.PrepareFlow(fn)
		if err != nil {
			return nil, err
		}
		return session.Inspect(q)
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

// Validate normalizes the view, opcode and window before a query runs.
func (q *Query) Validate() error {
	q.View = strings.ToLower(strings.TrimSpace(q.View))
	q.Opcode = strings.ToUpper(strings.TrimSpace(q.Opcode))
	if err := q.ValidateFlow(); err != nil {
		return err
	}
	if q.View == "summary" && q.Offset != 0 {
		return fmt.Errorf("summary has a single row")
	}
	switch q.View {
	case "summary", "cfg":
		if q.Opcode != "" {
			return fmt.Errorf("opcode requires pcode or dataflow")
		}
	case "pcode", "dataflow":
		if q.Opcode != "" {
			found := q.View == "dataflow" && q.Opcode == "INPUT"
			for code := pcode.OpCode(1); code < pcode.CPUI_MAX; code++ {
				if code.String() == q.Opcode {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("unknown p-code opcode %q", q.Opcode)
			}
		}
	default:
		return fmt.Errorf("view must be summary, cfg, pcode or dataflow")
	}
	if q.Offset < 0 || q.Limit < 0 {
		return fmt.Errorf("negative inspection window")
	}
	if q.Limit == 0 {
		q.Limit = 512
	}
	return nil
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
	out.Warnings = append([]string(nil), b.Warnings...)
	var regs map[string]string
	if q.View == "pcode" || q.View == "dataflow" {
		regs = engine.RegisterNamesByLocation()
	}
	if q.View == "dataflow" {
		out.collectFlow(fd, regs, q, nil)
		out.Warnings = append(out.Warnings, fd.AnalysisWarnings()...)
		return
	}
	out.Warnings = append(out.Warnings, fd.AnalysisWarnings()...)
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
	jumps := unresolvedJumps(fd)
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
					if jumps[op.Addr().Offset] {
						out.Summary.UnresolvedJumps++
						continue
					}
					out.Summary.Calls++
					out.Summary.IndirectCalls++
				case pcode.CPUI_LOAD:
					out.Summary.Loads++
				case pcode.CPUI_STORE:
					out.Summary.Stores++
				case pcode.CPUI_RETURN:
					if op.HaltType() == 0 && !jumps[op.Addr().Offset] {
						out.Summary.Returns++
					}
				}
				continue
			}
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
