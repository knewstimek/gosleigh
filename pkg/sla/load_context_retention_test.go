package sla

import (
	"runtime"
	"testing"
	"time"

	"github.com/knewstimek/gosleigh/pkg/address"
)

// A context must be collectable once its engine drops it, whether or not it
// queued commits. A process that decompiles many functions keeps every parsed
// instruction otherwise.
func TestParserContextIsNotRetained(t *testing.T) {
	freed := make(chan struct{})
	func() {
		ctx := NewParserContext(address.Address{Space: testLoadContextSpace("ram", address.SpaceKindProcessor, 1), Offset: 0x1000}, nil)
		ctx.ContextWords = []uint64{0}
		if err := ctx.AddCommit(ContextCommitBoundary{SymbolID: 1, Mask: 1}, ctx.BaseState); err != nil {
			t.Fatal(err)
		}
		if len(ctx.PendingCommits()) != 1 {
			t.Fatal("commit was not queued")
		}
		runtime.AddCleanup(ctx, func(done chan struct{}) { close(done) }, freed)
	}()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		runtime.GC()
		select {
		case <-freed:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatal("parser context is still reachable after its last use")
}
