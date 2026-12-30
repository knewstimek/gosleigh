package decomp

import (
	"fmt"
	"runtime/debug"
	"strings"

	"github.com/knewstimek/gosleigh/pkg/bridge"
	"github.com/knewstimek/gosleigh/pkg/pcode"
	"github.com/knewstimek/gosleigh/pkg/sla"
)

// InitialFlow excludes links, which recovers parameters on a different graph.
func (q Query) InitialFlow() bool {
	return strings.EqualFold(strings.TrimSpace(q.View), "dataflow") && !strings.EqualFold(strings.TrimSpace(q.Flow), "links")
}

// FlowSession serves sequential queries about a single initial SSA graph.
// Discard it after an engine error or a change in function inputs.
type FlowSession struct {
	fd       *pcode.Funcdata
	regs     map[string]string
	ids      map[uint32]*pcode.Varnode
	warnings []string
	preview  *BuildPreview
}

func (p *Program) PrepareFlow(fn Function) (*FlowSession, error) {
	s := new(FlowSession)
	_, err := p.run(fn, func(engine *sla.Engine, b *bridge.Result) {
		state := progress{}
		state.enter("analysis", b)
		s.preview = state.preview()
		s.fd = b.Funcdata
		s.regs = engine.RegisterNamesByLocation()
		s.fd.OpHeritage()
		s.fd.CalcInspectionMasks()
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
		s.ids = make(map[uint32]*pcode.Varnode)
		for _, v := range s.fd.GetVarnodeBank().AllVarnodes() {
			if hasID(v) {
				s.ids[v.CreateIndex()] = v
			}
		}
	}
	return s.ids[id]
}

func (s *FlowSession) Inspect(q Query) (out *Inspection, err error) {
	if err = q.Validate(); err != nil {
		return nil, err
	}
	if !q.InitialFlow() {
		return nil, fmt.Errorf("session requires initial dataflow")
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
