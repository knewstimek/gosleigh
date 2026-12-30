package decomp

import (
	"fmt"
	"runtime/debug"
	"sort"
	"strings"

	"github.com/knewstimek/gosleigh/pkg/bridge"
	"github.com/knewstimek/gosleigh/pkg/pcode"
	"github.com/knewstimek/gosleigh/pkg/sla"
)

// InitialFlow excludes links, which recovers parameters on a different graph.
func (q Query) InitialFlow() bool {
	return strings.EqualFold(strings.TrimSpace(q.View), "dataflow") && !strings.EqualFold(strings.TrimSpace(q.Flow), "links")
}

// FlowSession serves sequential queries about a single graph.
// Discard it after an engine error or a change in function inputs.
type FlowSession struct {
	fd       *pcode.Funcdata
	regs     map[string]string
	ids      []*pcode.Varnode
	blocks   map[*pcode.BlockBasic]int
	calls    map[*pcode.PcodeOp]*pcode.FuncCallSpecs
	sites    []*pcode.PcodeOp
	warnings []string
	preview  *BuildPreview
}

func (p *Program) PrepareFlow(fn Function) (*FlowSession, error) {
	return p.prepare(fn, false)
}

// PrepareLinks recovers arguments and returns once for repeated links queries.
func (p *Program) PrepareLinks(fn Function) (*FlowSession, error) {
	return p.prepare(fn, true)
}

func (p *Program) prepare(fn Function, links bool) (*FlowSession, error) {
	s := new(FlowSession)
	_, err := p.run(fn, func(engine *sla.Engine, b *bridge.Result) {
		state := progress{}
		state.enter("analysis", b)
		s.preview = state.preview()
		s.fd = b.Funcdata
		s.regs = engine.RegisterNamesByLocation()
		if links {
			s.prepareLinks()
		} else {
			s.fd.OpHeritage()
			s.fd.CalcInspectionMasks()
		}
		s.warnings = append([]string(nil), b.Warnings...)
		s.warnings = append(s.warnings, s.fd.AnalysisWarnings()...)
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (s *FlowSession) Preview() *BuildPreview {
	p := *s.preview
	p.Pcode = append([]string(nil), p.Pcode...)
	p.Warnings = append([]string(nil), p.Warnings...)
	return &p
}

func (s *FlowSession) lookup(id uint32) *pcode.Varnode {
	if s.ids == nil {
		s.ids = s.fd.GetVarnodeBank().CreationIndex()
	}
	if uint64(id) >= uint64(len(s.ids)) || !hasID(s.ids[id]) {
		return nil
	}
	return s.ids[id]
}

func (s *FlowSession) Inspect(q Query) (out *Inspection, err error) {
	if err = q.Validate(); err != nil {
		return nil, err
	}
	if q.View != "dataflow" || q.InitialFlow() != (s.calls == nil) {
		return nil, fmt.Errorf("query does not match dataflow session")
	}
	defer func() {
		if r := recover(); r != nil {
			out = nil
			err = &Failure{Stage: "query", Partial: s.Preview(), Err: fmt.Errorf("%w: %v\n%s", ErrPanic, r, debug.Stack())}
		}
	}()
	out = &Inspection{Warnings: append([]string(nil), s.warnings...)}
	out.collectFlow(s.fd, s.regs, q, s)
	return out, nil
}

func (s *FlowSession) prepareLinks() {
	fd := s.fd
	jumps := unresolvedJumps(fd)
	db := pcode.NewActionDatabase()
	db.BuildUniversalAction(nil)
	db.BuildDefaultGroups()
	a := db.SetCurrent("paramid")
	a.Reset(fd)
	a.Perform(fd)
	s.calls = make(map[*pcode.PcodeOp]*pcode.FuncCallSpecs)
	for i, n := 0, fd.NumCalls(); i < n; i++ {
		if fc := fd.GetCallSpecs(i); fc != nil {
			s.calls[fc.GetOp()] = fc
		}
	}
	for op := range s.allOps {
		if jumps[op.Addr().Offset] || op.HaltType() != 0 {
			continue
		}
		switch op.Code() {
		case pcode.CPUI_CALL, pcode.CPUI_CALLIND, pcode.CPUI_RETURN:
			s.sites = append(s.sites, op)
		}
	}
}

func (s *FlowSession) allOps(yield func(*pcode.PcodeOp) bool) {
	graph := s.fd.GetBasicBlocks()
	for i := 0; i < graph.GetSize(); i++ {
		b := graph.GetBlock(i).Concrete().(*pcode.BlockBasic)
		for op := b.FirstOp(); op != nil; op = op.NextOp() {
			if !op.IsDead() && !yield(op) {
				return
			}
		}
	}
}

// Selected operations retain the same block and row order as a full query.
func (s *FlowSession) ordered(selected map[*pcode.PcodeOp]bool) []*pcode.PcodeOp {
	ops := make([]*pcode.PcodeOp, 0, len(selected))
	for op := range selected {
		if op != nil && !op.IsDead() && op.Parent() != nil {
			ops = append(ops, op)
		}
	}
	if len(ops) < 2 {
		return ops
	}
	if s.blocks == nil {
		graph := s.fd.GetBasicBlocks()
		s.blocks = make(map[*pcode.BlockBasic]int, graph.GetSize())
		for i := 0; i < graph.GetSize(); i++ {
			s.blocks[graph.GetBlock(i).Concrete().(*pcode.BlockBasic)] = i
		}
	}
	sort.Slice(ops, func(i, j int) bool {
		a, b := ops[i], ops[j]
		if a.Parent() != b.Parent() {
			return s.blocks[a.Parent()] < s.blocks[b.Parent()]
		}
		return a.Parent().Position(a) < b.Parent().Position(b)
	})
	return ops
}
