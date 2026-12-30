package decomp

import (
	"testing"

	"github.com/knewstimek/gosleigh/pkg/bridge"
	"github.com/knewstimek/gosleigh/pkg/pcode"
	"github.com/knewstimek/gosleigh/pkg/sla"
)

func TestFailurePreview(t *testing.T) {
	var state progress
	b := &bridge.Result{Graph: new(pcode.BlockGraph), Instructions: make([]sla.InstructionTranslation, 10), Warnings: []string{"initial"}}
	for i := range b.Instructions {
		b.Instructions[i].Address.Offset = uint64(i + 16)
		b.Instructions[i].Ops = []pcode.RawOp{{OpCode: pcode.CPUI_COPY}}
	}
	state.enter("analysis", b)
	b.Graph = nil
	state.enter("print", b)
	got := state.preview()
	b.Warnings[0] = "changed"
	if state.stage != "print" || got.Instructions != 10 || len(got.Pcode) != 8 || got.Pcode[0] != "0x10: COPY" || got.Warnings[0] != "initial" {
		t.Fatalf("unexpected preview: %+v", got)
	}
}
