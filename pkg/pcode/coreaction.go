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

// ActionStart gathers raw p-code for a function.
// C++ parity: coreaction.hh ActionStart
type ActionStart struct{ ActionBase }

var _ Action = (*ActionStart)(nil)

// NewActionStart constructs ActionStart.
// C++ parity: coreaction.hh ActionStart::ActionStart
func NewActionStart(group string) *ActionStart {
	act := &ActionStart{}
	act.ActionBase = NewActionBase(act, 0, "start", group)
	return act
}

// Clone clones ActionStart for the provided group list.
// C++ parity: coreaction.hh ActionStart::clone
func (a *ActionStart) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionStart(a.GetGroup())
}

// Apply starts processing.
// C++ parity: coreaction.hh ActionStart::apply
func (a *ActionStart) Apply(data *Funcdata) int {
	data.StartProcessing()
	return 0
}

// ActionStop performs post-processing after decompilation.
// C++ parity: coreaction.hh ActionStop
type ActionStop struct{ ActionBase }

var _ Action = (*ActionStop)(nil)

// NewActionStop constructs ActionStop.
// C++ parity: coreaction.hh ActionStop::ActionStop
func NewActionStop(group string) *ActionStop {
	act := &ActionStop{}
	act.ActionBase = NewActionBase(act, 0, "stop", group)
	return act
}

// Clone clones ActionStop for the provided group list.
// C++ parity: coreaction.hh ActionStop::clone
func (a *ActionStop) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionStop(a.GetGroup())
}

// Apply stops processing.
// C++ parity: coreaction.hh ActionStop::apply
func (a *ActionStop) Apply(data *Funcdata) int {
	data.StopProcessing()
	return 0
}

// ActionStartCleanUp starts the post-transform clean-up phase.
// C++ parity: coreaction.hh ActionStartCleanUp
type ActionStartCleanUp struct{ ActionBase }

var _ Action = (*ActionStartCleanUp)(nil)

// NewActionStartCleanUp constructs ActionStartCleanUp.
// C++ parity: coreaction.hh ActionStartCleanUp::ActionStartCleanUp
func NewActionStartCleanUp(group string) *ActionStartCleanUp {
	act := &ActionStartCleanUp{}
	act.ActionBase = NewActionBase(act, 0, "startcleanup", group)
	return act
}

// Clone clones ActionStartCleanUp for the provided group list.
// C++ parity: coreaction.hh ActionStartCleanUp::clone
func (a *ActionStartCleanUp) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionStartCleanUp(a.GetGroup())
}

// Apply starts the clean-up phase.
// C++ parity: coreaction.hh ActionStartCleanUp::apply
func (a *ActionStartCleanUp) Apply(data *Funcdata) int {
	data.StartCleanUp()
	return 0
}

// ActionStartTypes enables type recovery and marks the transition when first seen.
// C++ parity: coreaction.hh ActionStartTypes
type ActionStartTypes struct{ ActionBase }

var _ Action = (*ActionStartTypes)(nil)

// NewActionStartTypes constructs ActionStartTypes.
// C++ parity: coreaction.hh ActionStartTypes::ActionStartTypes
func NewActionStartTypes(group string) *ActionStartTypes {
	act := &ActionStartTypes{}
	act.ActionBase = NewActionBase(act, 0, "starttypes", group)
	return act
}

// Reset enables type recovery before the action runs.
// C++ parity: coreaction.hh ActionStartTypes::reset
func (a *ActionStartTypes) Reset(data *Funcdata) {
	data.SetTypeRecovery(true)
}

// Clone clones ActionStartTypes for the provided group list.
// C++ parity: coreaction.hh ActionStartTypes::clone
func (a *ActionStartTypes) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionStartTypes(a.GetGroup())
}

// Apply starts type recovery if it is not already active.
// C++ parity: coreaction.hh ActionStartTypes::apply
func (a *ActionStartTypes) Apply(data *Funcdata) int {
	if data.StartTypeRecovery() {
		a.count++
	}
	return 0
}

// ActionHeritage builds SSA heritage for a function.
// C++ parity: coreaction.hh ActionHeritage
type ActionHeritage struct{ ActionBase }

var _ Action = (*ActionHeritage)(nil)

// NewActionHeritage constructs ActionHeritage.
// C++ parity: coreaction.hh ActionHeritage::ActionHeritage
func NewActionHeritage(group string) *ActionHeritage {
	act := &ActionHeritage{}
	act.ActionBase = NewActionBase(act, 0, "heritage", group)
	return act
}

// Clone clones ActionHeritage for the provided group list.
// C++ parity: coreaction.hh ActionHeritage::clone
func (a *ActionHeritage) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionHeritage(a.GetGroup())
}

// Apply runs heritage.
// C++ parity: coreaction.hh ActionHeritage::apply
func (a *ActionHeritage) Apply(data *Funcdata) int {
	data.OpHeritage()
	return 0
}

// ActionNonzeroMask computes non-zero masks.
// C++ parity: coreaction.hh ActionNonzeroMask
type ActionNonzeroMask struct{ ActionBase }

var _ Action = (*ActionNonzeroMask)(nil)

// NewActionNonzeroMask constructs ActionNonzeroMask.
// C++ parity: coreaction.hh ActionNonzeroMask::ActionNonzeroMask
func NewActionNonzeroMask(group string) *ActionNonzeroMask {
	act := &ActionNonzeroMask{}
	act.ActionBase = NewActionBase(act, 0, "nonzeromask", group)
	return act
}

// Clone clones ActionNonzeroMask for the provided group list.
// C++ parity: coreaction.hh ActionNonzeroMask::clone
func (a *ActionNonzeroMask) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionNonzeroMask(a.GetGroup())
}

// Apply computes non-zero masks.
// C++ parity: coreaction.hh ActionNonzeroMask::apply
func (a *ActionNonzeroMask) Apply(data *Funcdata) int {
	data.CalcNZMask()
	return 0
}

// ActionCopyMarker marks COPY operations as non-printing.
// C++ parity: coreaction.hh ActionCopyMarker
type ActionCopyMarker struct{ ActionBase }

var _ Action = (*ActionCopyMarker)(nil)

// NewActionCopyMarker constructs ActionCopyMarker.
// C++ parity: coreaction.hh ActionCopyMarker::ActionCopyMarker
func NewActionCopyMarker(group string) *ActionCopyMarker {
	act := &ActionCopyMarker{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "copymarker", group)
	return act
}

// Clone clones ActionCopyMarker for the provided group list.
// C++ parity: coreaction.hh ActionCopyMarker::clone
func (a *ActionCopyMarker) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionCopyMarker(a.GetGroup())
}

// Apply marks internal COPYs.
// C++ parity: coreaction.hh ActionCopyMarker::apply
func (a *ActionCopyMarker) Apply(data *Funcdata) int {
	NewMerge(data).markInternalCopies()
	return 0
}

// ActionDominantCopy collapses repeated COPY sources to a dominant COPY.
// C++ parity: coreaction.hh ActionDominantCopy
type ActionDominantCopy struct{ ActionBase }

var _ Action = (*ActionDominantCopy)(nil)

// NewActionDominantCopy constructs ActionDominantCopy.
// C++ parity: coreaction.hh ActionDominantCopy::ActionDominantCopy
func NewActionDominantCopy(group string) *ActionDominantCopy {
	act := &ActionDominantCopy{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "dominantcopy", group)
	return act
}

// Clone clones ActionDominantCopy for the provided group list.
// C++ parity: coreaction.hh ActionDominantCopy::clone
func (a *ActionDominantCopy) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDominantCopy(a.GetGroup())
}

// Apply processes copy trims.
// C++ parity: coreaction.hh ActionDominantCopy::apply
func (a *ActionDominantCopy) Apply(data *Funcdata) int {
	NewMerge(data).processCopyTrims()
	return 0
}

// ActionMapGlobals creates symbols for discovered globals.
// C++ parity: coreaction.hh ActionMapGlobals
type ActionMapGlobals struct{ ActionBase }

var _ Action = (*ActionMapGlobals)(nil)

// NewActionMapGlobals constructs ActionMapGlobals.
// C++ parity: coreaction.hh ActionMapGlobals::ActionMapGlobals
func NewActionMapGlobals(group string) *ActionMapGlobals {
	act := &ActionMapGlobals{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "mapglobals", group)
	return act
}

// Clone clones ActionMapGlobals for the provided group list.
// C++ parity: coreaction.hh ActionMapGlobals::clone
func (a *ActionMapGlobals) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMapGlobals(a.GetGroup())
}

// Apply maps globals.
// C++ parity: coreaction.hh ActionMapGlobals::apply
func (a *ActionMapGlobals) Apply(data *Funcdata) int {
	data.MapGlobals()
	return 0
}

// ActionMarkIndirectOnly marks Varnodes only used by INDIRECT ops.
// C++ parity: coreaction.hh ActionMarkIndirectOnly
type ActionMarkIndirectOnly struct{ ActionBase }

var _ Action = (*ActionMarkIndirectOnly)(nil)

// NewActionMarkIndirectOnly constructs ActionMarkIndirectOnly.
// C++ parity: coreaction.hh ActionMarkIndirectOnly::ActionMarkIndirectOnly
func NewActionMarkIndirectOnly(group string) *ActionMarkIndirectOnly {
	act := &ActionMarkIndirectOnly{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "markindirectonly", group)
	return act
}

// Clone clones ActionMarkIndirectOnly for the provided group list.
// C++ parity: coreaction.hh ActionMarkIndirectOnly::clone
func (a *ActionMarkIndirectOnly) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMarkIndirectOnly(a.GetGroup())
}

// Apply marks indirect-only values.
// C++ parity: coreaction.hh ActionMarkIndirectOnly::apply
func (a *ActionMarkIndirectOnly) Apply(data *Funcdata) int {
	data.MarkIndirectOnly()
	return 0
}

// ActionMergeAdjacent merges adjacent input/output Varnodes.
// C++ parity: coreaction.hh ActionMergeAdjacent
type ActionMergeAdjacent struct{ ActionBase }

var _ Action = (*ActionMergeAdjacent)(nil)

// NewActionMergeAdjacent constructs ActionMergeAdjacent.
// C++ parity: coreaction.hh ActionMergeAdjacent::ActionMergeAdjacent
func NewActionMergeAdjacent(group string) *ActionMergeAdjacent {
	act := &ActionMergeAdjacent{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "mergeadjacent", group)
	return act
}

// Clone clones ActionMergeAdjacent for the provided group list.
// C++ parity: coreaction.hh ActionMergeAdjacent::clone
func (a *ActionMergeAdjacent) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMergeAdjacent(a.GetGroup())
}

// Apply merges adjacent Varnodes.
// C++ parity: coreaction.hh ActionMergeAdjacent::apply
func (a *ActionMergeAdjacent) Apply(data *Funcdata) int {
	NewMerge(data).MergeAdjacent()
	return 0
}

// ActionMergeMultiEntry merges Varnodes with multiple SymbolEntrys.
// C++ parity: coreaction.hh ActionMergeMultiEntry
type ActionMergeMultiEntry struct{ ActionBase }

var _ Action = (*ActionMergeMultiEntry)(nil)

// NewActionMergeMultiEntry constructs ActionMergeMultiEntry.
// C++ parity: coreaction.hh ActionMergeMultiEntry::ActionMergeMultiEntry
func NewActionMergeMultiEntry(group string) *ActionMergeMultiEntry {
	act := &ActionMergeMultiEntry{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "mergemultientry", group)
	return act
}

// Clone clones ActionMergeMultiEntry for the provided group list.
// C++ parity: coreaction.hh ActionMergeMultiEntry::clone
func (a *ActionMergeMultiEntry) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMergeMultiEntry(a.GetGroup())
}

// Apply merges multi-entry symbols.
// C++ parity: coreaction.hh ActionMergeMultiEntry::apply
func (a *ActionMergeMultiEntry) Apply(data *Funcdata) int {
	NewMerge(data).mergeMultiEntry()
	return 0
}

// ActionMergeType merges Varnodes by data type.
// C++ parity: coreaction.hh ActionMergeType
type ActionMergeType struct{ ActionBase }

var _ Action = (*ActionMergeType)(nil)

// NewActionMergeType constructs ActionMergeType.
// C++ parity: coreaction.hh ActionMergeType::ActionMergeType
func NewActionMergeType(group string) *ActionMergeType {
	act := &ActionMergeType{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "mergetype", group)
	return act
}

// Clone clones ActionMergeType for the provided group list.
// C++ parity: coreaction.hh ActionMergeType::clone
func (a *ActionMergeType) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMergeType(a.GetGroup())
}

// Apply merges by datatype.
// C++ parity: coreaction.hh ActionMergeType::apply
func (a *ActionMergeType) Apply(data *Funcdata) int {
	NewMerge(data).mergeByDatatype()
	return 0
}

// ActionSpacebase marks and types stack-pointer Varnodes.
// C++ parity: coreaction.hh ActionSpacebase
type ActionSpacebase struct{ ActionBase }

var _ Action = (*ActionSpacebase)(nil)

// NewActionSpacebase constructs ActionSpacebase.
// C++ parity: coreaction.hh ActionSpacebase::ActionSpacebase
func NewActionSpacebase(group string) *ActionSpacebase {
	act := &ActionSpacebase{}
	act.ActionBase = NewActionBase(act, 0, "spacebase", group)
	return act
}

// Clone clones ActionSpacebase for the provided group list.
// C++ parity: coreaction.hh ActionSpacebase::clone
func (a *ActionSpacebase) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionSpacebase(a.GetGroup())
}

// Apply runs spacebase processing.
// C++ parity: coreaction.hh ActionSpacebase::apply
func (a *ActionSpacebase) Apply(data *Funcdata) int {
	data.Spacebase()
	return 0
}

// ActionForceGoto applies force-goto overrides.
// C++ parity: coreaction.cc ActionForceGoto
type ActionForceGoto struct{ ActionBase }

var _ Action = (*ActionForceGoto)(nil)

// NewActionForceGoto constructs ActionForceGoto.
// C++ parity: coreaction.cc ActionForceGoto::ActionForceGoto
func NewActionForceGoto(group string) *ActionForceGoto {
	act := &ActionForceGoto{}
	act.ActionBase = NewActionBase(act, 0, "forcegoto", group)
	return act
}

// Clone clones ActionForceGoto for the provided group list.
// C++ parity: coreaction.cc ActionForceGoto::clone
func (a *ActionForceGoto) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionForceGoto(a.GetGroup())
}

// Apply applies force-goto overrides.
// C++ parity: coreaction.cc ActionForceGoto::apply
func (a *ActionForceGoto) Apply(data *Funcdata) int {
	data.ApplyForceGoto()
	return 0
}

// ActionStructureTransform gives structured blocks a final transformation pass.
// C++ parity: blockaction.hh ActionStructureTransform
type ActionStructureTransform struct{ ActionBase }

var _ Action = (*ActionStructureTransform)(nil)

// NewActionStructureTransform constructs ActionStructureTransform.
// C++ parity: blockaction.hh ActionStructureTransform::ActionStructureTransform
func NewActionStructureTransform(group string) *ActionStructureTransform {
	act := &ActionStructureTransform{}
	act.ActionBase = NewActionBase(act, 0, "structuretransform", group)
	return act
}

// Clone clones ActionStructureTransform for the provided group list.
// C++ parity: blockaction.hh ActionStructureTransform::clone
func (a *ActionStructureTransform) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionStructureTransform(a.GetGroup())
}

// Apply runs the final structure transform.
// C++ parity: blockaction.cc ActionStructureTransform::apply
func (a *ActionStructureTransform) Apply(data *Funcdata) int {
	data.GetStructure().FinalTransform(data)
	return 0
}

// ActionFuncLinkOutOnly prepares call outputs only.
// C++ parity: coreaction.hh ActionFuncLinkOutOnly
type ActionFuncLinkOutOnly struct{ ActionBase }

var _ Action = (*ActionFuncLinkOutOnly)(nil)

// NewActionFuncLinkOutOnly constructs ActionFuncLinkOutOnly.
// C++ parity: coreaction.hh ActionFuncLinkOutOnly::ActionFuncLinkOutOnly
func NewActionFuncLinkOutOnly(group string) *ActionFuncLinkOutOnly {
	act := &ActionFuncLinkOutOnly{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "funclink_outonly", group)
	return act
}

// Clone clones ActionFuncLinkOutOnly for the provided group list.
// C++ parity: coreaction.hh ActionFuncLinkOutOnly::clone
func (a *ActionFuncLinkOutOnly) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionFuncLinkOutOnly(a.GetGroup())
}

// Apply is a scaffolded no-op because the call-spec pipeline is not yet ported.
// C++ parity: coreaction.cc ActionFuncLinkOutOnly::apply
func (a *ActionFuncLinkOutOnly) Apply(data *Funcdata) int {
	_ = data
	return 0
}

// ActionUnreachable removes unreachable blocks.
// C++ parity: coreaction.hh ActionUnreachable
type ActionUnreachable struct{ ActionBase }

var _ Action = (*ActionUnreachable)(nil)

// NewActionUnreachable constructs ActionUnreachable.
// C++ parity: coreaction.hh ActionUnreachable::ActionUnreachable
func NewActionUnreachable(group string) *ActionUnreachable {
	act := &ActionUnreachable{}
	act.ActionBase = NewActionBase(act, 0, "unreachable", group)
	return act
}

// Clone clones ActionUnreachable for the provided group list.
// C++ parity: coreaction.hh ActionUnreachable::clone
func (a *ActionUnreachable) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionUnreachable(a.GetGroup())
}

// Apply removes unreachable blocks.
// C++ parity: coreaction.cc ActionUnreachable::apply
func (a *ActionUnreachable) Apply(data *Funcdata) int {
	if data.RemoveUnreachableBlocks(true, false) {
		a.count++
	}
	return 0
}

// ActionDoNothing removes blocks that do nothing.
// C++ parity: coreaction.hh ActionDoNothing
type ActionDoNothing struct{ ActionBase }

var _ Action = (*ActionDoNothing)(nil)

// NewActionDoNothing constructs ActionDoNothing.
// C++ parity: coreaction.hh ActionDoNothing::ActionDoNothing
func NewActionDoNothing(group string) *ActionDoNothing {
	act := &ActionDoNothing{}
	act.ActionBase = NewActionBase(act, ActionRuleRepeatApply, "donothing", group)
	return act
}

// Clone clones ActionDoNothing for the provided group list.
// C++ parity: coreaction.hh ActionDoNothing::clone
func (a *ActionDoNothing) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDoNothing(a.GetGroup())
}

// Apply removes the first do-nothing (marker-only) basic block it finds. A
// self-looping do-nothing block is flagged (and warned about) rather than
// removed; any other removable block is collapsed to its single successor.
// After a removal it increments count and returns so the mainloop re-runs.
// C++ parity: coreaction.cc ActionDoNothing::apply (coreaction.cc:3473)
func (a *ActionDoNothing) Apply(data *Funcdata) int {
	graph := data.GetBasicBlocks()
	if graph == nil {
		return 0
	}
	for i := 0; i < graph.GetSize(); i++ {
		bb := asBasic(graph.GetBlock(i))
		if bb == nil || !bb.IsDoNothing() {
			continue
		}
		if bb.SizeOut() == 1 && bb.OutEdge(0).Point == &bb.FlowBlock { // infinite loop
			if !bb.IsDonothingLoop() {
				bb.SetDonothingLoop()
				// C++ emits data.warning("Do nothing block with infinite loop");
				// the Go pipeline has no warning sink yet, so just flag it.
			}
		} else if bb.UnblockedMulti(0) {
			data.RemoveDoNothingBlock(bb)
			a.count++
			return 0
		}
	}
	return 0
}

// ActionRedundBranch removes redundant branches.
// C++ parity: coreaction.hh ActionRedundBranch
type ActionRedundBranch struct{ ActionBase }

var _ Action = (*ActionRedundBranch)(nil)

// NewActionRedundBranch constructs ActionRedundBranch.
// C++ parity: coreaction.hh ActionRedundBranch::ActionRedundBranch
func NewActionRedundBranch(group string) *ActionRedundBranch {
	act := &ActionRedundBranch{}
	act.ActionBase = NewActionBase(act, 0, "redundbranch", group)
	return act
}

// Clone clones ActionRedundBranch for the provided group list.
// C++ parity: coreaction.hh ActionRedundBranch::clone
func (a *ActionRedundBranch) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionRedundBranch(a.GetGroup())
}

// Apply removes redundant branches: a CBRANCH whose true and false targets are
// the same block is stripped to a fall-through.
// C++ parity: coreaction.cc ActionRedundBranch::apply.
//
// A single-exit block is also spliced into a single-entry successor.
func (a *ActionRedundBranch) Apply(data *Funcdata) int {
	graph := data.GetBasicBlocks()
	for i := 0; i < graph.GetSize(); i++ {
		bb := asBasic(graph.GetBlock(i))
		if bb == nil || bb.SizeOut() == 0 {
			continue
		}
		bl := bb.OutEdge(0).Point
		if bb.SizeOut() == 1 {
			// Do not splice a block coming from a single exit switch: that
			// prevents a possible second stage recovery.
			if bl.SizeIn() == 1 && !bl.HasFlag(BlockFlagEntryPoint) && !bb.HasFlag(BlockFlagSwitchOut) {
				data.spliceBlockBasic(bb)
				a.count++
				i = -1 // A block was removed: restart the scan
			}
			continue
		}
		// Are all exits to the same block (bl)?
		allSame := true
		for j := 1; j < bb.SizeOut(); j++ {
			if bb.OutEdge(j).Point != bl {
				allSame = false
				break
			}
		}
		if !allSame {
			continue
		}
		data.RemoveBranch(bb, 1) // Remove the branch instruction
		a.count++
	}
	return 0 // Indicate full rule was applied
}

// ActionDeterminedBranch removes branches with constant conditions.
// C++ parity: coreaction.hh ActionDeterminedBranch
type ActionDeterminedBranch struct{ ActionBase }

var _ Action = (*ActionDeterminedBranch)(nil)

// NewActionDeterminedBranch constructs ActionDeterminedBranch.
// C++ parity: coreaction.hh ActionDeterminedBranch::ActionDeterminedBranch
func NewActionDeterminedBranch(group string) *ActionDeterminedBranch {
	act := &ActionDeterminedBranch{}
	act.ActionBase = NewActionBase(act, 0, "determinedbranch", group)
	return act
}

// Clone clones ActionDeterminedBranch for the provided group list.
// C++ parity: coreaction.hh ActionDeterminedBranch::clone
func (a *ActionDeterminedBranch) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDeterminedBranch(a.GetGroup())
}

// Apply removes determined branches.
// C++ parity: coreaction.cc ActionDeterminedBranch::apply
func (a *ActionDeterminedBranch) Apply(data *Funcdata) int {
	graph := data.GetBasicBlocks()
	for i := 0; i < graph.GetSize(); i++ {
		bb, ok := graph.GetBlock(i).Concrete().(*BlockBasic)
		if !ok || bb.EmptyOp() {
			continue
		}
		cbranch := bb.LastOp()
		if cbranch.Code() != CPUI_CBRANCH || !cbranch.Input(1).IsConstant() {
			continue
		}
		num := 1
		if (cbranch.Input(1).Offset() != 0) != cbranch.HasFlag(PcodeOpBooleanFlip) {
			num = 0
		}
		data.RemoveBranch(bb, num)
		a.count++
	}
	return 0
}

// ActionMappedLocalSync synchronizes local symbols with Varnodes.
// C++ parity: coreaction.hh ActionMappedLocalSync
type ActionMappedLocalSync struct{ ActionBase }

var _ Action = (*ActionMappedLocalSync)(nil)

// NewActionMappedLocalSync constructs ActionMappedLocalSync.
// C++ parity: coreaction.hh ActionMappedLocalSync::ActionMappedLocalSync
func NewActionMappedLocalSync(group string) *ActionMappedLocalSync {
	act := &ActionMappedLocalSync{}
	act.ActionBase = NewActionBase(act, 0, "mapped_local_sync", group)
	return act
}

// Clone clones ActionMappedLocalSync for the provided group list.
// C++ parity: coreaction.hh ActionMappedLocalSync::clone
func (a *ActionMappedLocalSync) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMappedLocalSync(a.GetGroup())
}

// Apply synchronizes symbols and Varnodes.
// C++ parity: coreaction.cc ActionMappedLocalSync::apply
func (a *ActionMappedLocalSync) Apply(data *Funcdata) int {
	if data.SyncVarnodesWithSymbols(data.GetScopeLocal(), true, true) {
		a.count++
	}
	return 0
}

// ActionNormalizeSetup clears prototype locks before normalize-mode analysis.
// C++ parity: coreaction.hh ActionNormalizeSetup
type ActionNormalizeSetup struct{ ActionBase }

var _ Action = (*ActionNormalizeSetup)(nil)

// NewActionNormalizeSetup constructs ActionNormalizeSetup.
// C++ parity: coreaction.hh ActionNormalizeSetup::ActionNormalizeSetup
func NewActionNormalizeSetup(group string) *ActionNormalizeSetup {
	act := &ActionNormalizeSetup{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "normalizesetup", group)
	return act
}

// Clone clones ActionNormalizeSetup for the provided group list.
// C++ parity: coreaction.hh ActionNormalizeSetup::clone
func (a *ActionNormalizeSetup) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionNormalizeSetup(a.GetGroup())
}

// Apply clears prototype locks and input classification.
// C++ parity: coreaction.cc ActionNormalizeSetup::apply
func (a *ActionNormalizeSetup) Apply(data *Funcdata) int {
	fp := data.GetFuncProto()
	if fp == nil {
		return 0
	}
	fp.ClearInput()
	fp.SetModelLock(false)
	fp.SetOutputLock(false)
	return 0
}

// ActionPrototypeTypes applies prototype types to recovered parameters and returns.
// C++ parity: coreaction.hh ActionPrototypeTypes
type ActionPrototypeTypes struct{ ActionBase }

var _ Action = (*ActionPrototypeTypes)(nil)

// NewActionPrototypeTypes constructs ActionPrototypeTypes.
// C++ parity: coreaction.hh ActionPrototypeTypes::ActionPrototypeTypes
func NewActionPrototypeTypes(group string) *ActionPrototypeTypes {
	act := &ActionPrototypeTypes{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "prototypetypes", group)
	return act
}

// Clone clones ActionPrototypeTypes for the provided group list.
// C++ parity: coreaction.hh ActionPrototypeTypes::clone
func (a *ActionPrototypeTypes) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionPrototypeTypes(a.GetGroup())
}

// extendInput inserts a widening op when the input varnode is smaller than the prototype.
// TODO known mismatch: Ghidra's FuncProto::assumedInputExtension chooses the exact
// extension opcode from the calling convention model. Gosleigh uses a size/type heuristic.
// C++ parity: ActionPrototypeTypes::extendInput
func (a *ActionPrototypeTypes) extendInput(data *Funcdata, invn *Varnode, param *HighVariable, topbl *BlockBasic) {
	if data == nil || invn == nil || param == nil || topbl == nil || param.Type() == nil {
		return
	}
	if invn.Size() >= param.Type().Size() {
		return
	}
	opcode := CPUI_INT_ZEXT
	if param.Type().Metatype() == TYPE_INT {
		opcode = CPUI_INT_SEXT
	}
	start := topbl.FirstOp()
	if start == nil {
		return
	}
	extop := data.NewOp(1, start.Addr())
	data.NewVarnodeOut(param.Type().Size(), invn.Addr(), extop)
	data.OpSetOpcode(extop, opcode)
	data.OpSetInput(extop, invn, 0)
	data.OpInsertBegin(extop, topbl)
}

// Apply applies the prototype model to locked inputs and outputs.
// C++ parity: coreaction.cc ActionPrototypeTypes::apply
func (a *ActionPrototypeTypes) Apply(data *Funcdata) int {
	// Set the evaluation prototype model if not already locked. The C++ Funcdata
	// is constructed with a FuncProto + ScopeLocal (funcdata.cc:66-70) and
	// ActionPrototypeTypes::apply then calls setModel(defaultfp). Gosleigh bundles
	// the model into FuncProto/ScopeLocal, so when none is attached (the
	// universal-action tree path) we create both here from the architecture
	// default model. The hand-ordered decompile driver attaches its own FuncProto
	// via ApplyCallingConvention before this would run, so fp is non-nil there.
	// C++ parity: coreaction.cc ActionPrototypeTypes::apply (4626-4630).
	evalfp := data.EvalCurrentModel()
	fp := data.GetFuncProto()
	if fp == nil {
		if evalfp == nil {
			return 0
		}
		fp = NewFuncProto(evalfp)
		data.SetFuncProto(fp)
		if data.GetScopeLocal() == nil {
			data.SetScopeLocal(NewScopeLocal(evalfp))
		}
	} else if evalfp != nil && !fp.IsModelLocked() && !fp.HasMatchingModel(evalfp) {
		fp.SetModel(evalfp)
	}

	if fp.HasThisPointer() {
		fp.PrepareThisPointer()
	}

	for _, op := range data.GetPcodeOpBank().AllOps() {
		if op == nil || op.IsDead() || op.Code() != CPUI_RETURN {
			continue
		}
		if op.NumInput() == 0 {
			continue
		}
		in0 := op.Input(0)
		if in0 != nil && !in0.IsConstant() {
			zeroConst := data.NewConstant(in0.Size(), 0)
			data.OpSetInput(op, zeroConst, 0)
		}
	}

	if fp.IsOutputLocked() {
		out := fp.GetOutput()
		if out != nil && out.Type() != nil && out.Type().Metatype() != TYPE_VOID {
			// Determine the return storage. An injected locked prototype supplies
			// the address/size explicitly (OutputStorage); otherwise fall back to
			// the address of an existing output HighVariable instance. C++ reads
			// outparam->getAddress()/getSize() directly (coreaction.cc:4655).
			lockAddr, lockSize, hasLockAddr := fp.OutputStorage()
			for _, op := range data.GetPcodeOpBank().AllOps() {
				if op == nil || op.IsDead() || op.Code() != CPUI_RETURN || op.HaltType() != 0 {
					continue
				}
				var addr address.Address
				var size int32
				if hasLockAddr {
					addr = lockAddr
					size = lockSize
				} else if out.NumInstances() > 0 && out.GetInstance(0) != nil {
					addr = out.GetInstance(0).Addr()
					size = out.Type().Size()
				} else {
					continue
				}
				vn := data.NewVarnode(size, addr)
				// Append the return carrier as a new RETURN input. opInsertInput
				// grows the input list; opSetInput cannot extend past the current
				// arity. C++ parity: data.opInsertInput(op,vn,op->numInput())
				// (coreaction.cc:4656).
				data.OpInsertInput(op, vn, op.NumInput())
				vn.UpdateTypeLock(out.Type(), true, true) // C++ parity: vn->updateType(outparam->getType(),true,true)
			}
		}
	} else {
		// Initiate gathering potential return values: install an active output so
		// the subsequent Heritage::guardReturns appends the return register to each
		// RETURN op and SSA renaming connects it to the dominating definition.
		// C++ parity: coreaction.cc:4662 data.initActiveOutput().
		if fp.GetActiveOutput() == nil {
			fp.SetActiveOutput(NewParamActive(false))
		}
	}

	// The function's own locked parameters exist as inputs from the start,
	// at their full storage size. C++ parity: ActionPrototypeTypes::apply
	// (locked input: newVarnode + setInputVarnode + setLockedInput).
	for _, slot := range fp.selfLocked {
		if slot.Size <= 0 {
			continue
		}
		vn := data.FindVarnodeInput(slot.Size, slot.Addr)
		if vn == nil {
			vn = data.SetInputVarnode(data.NewVarnode(slot.Size, slot.Addr))
		}
		vn.SetAddlFlags(VarnodeLockedInput)
		if slot.Type != nil && slot.Type.Size() == slot.Size {
			SetVarnodeType(vn, slot.Type)
			vn.SetFlags(VarnodeTypeLock)
		}
	}
	if fp.IsInputLocked() {
		var topbl *BlockBasic
		if bg := data.GetBasicBlocks(); bg != nil && bg.GetSize() > 0 {
			if concrete, ok := bg.GetBlock(0).Concrete().(*BlockBasic); ok {
				topbl = concrete
			}
		}
		if topbl != nil {
			for i := 0; i < fp.NumParams(); i++ {
				param := fp.GetParam(i)
				if param == nil || param.NumInstances() == 0 {
					continue
				}
				for _, invn := range param.Instances() {
					if invn == nil {
						continue
					}
					invn.SetAddlFlags(VarnodeLockedInput)
					if param.Type() != nil {
						a.extendInput(data, invn, param, topbl)
					}
					if param.Type() != nil && param.Type().Metatype() == TYPE_PTR && param.Type().Size() == invn.Size() {
						invn.SetPtrFlow()
					}
				}
			}
		}
	}

	return 0
}

// ActionDefaultParams applies the default calling convention to calls without a prototype.
// C++ parity: coreaction.hh ActionDefaultParams
type ActionDefaultParams struct{ ActionBase }

var _ Action = (*ActionDefaultParams)(nil)

// NewActionDefaultParams constructs ActionDefaultParams.
// C++ parity: coreaction.hh ActionDefaultParams::ActionDefaultParams
func NewActionDefaultParams(group string) *ActionDefaultParams {
	act := &ActionDefaultParams{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "defaultparams", group)
	return act
}

// Clone clones ActionDefaultParams for the provided group list.
// C++ parity: coreaction.hh ActionDefaultParams::clone
func (a *ActionDefaultParams) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDefaultParams(a.GetGroup())
}

// Apply applies the default model to any call op without an explicit prototype.
// TODO known mismatch: Gosleigh does not yet track callee Funcdata linkage or
// upon-return p-code injection, so the callee copy branch is reduced to the local model.
// C++ parity: coreaction.cc ActionDefaultParams::apply
func (a *ActionDefaultParams) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	// C++ uses data.getArch()->evalfp_called (special "evaluate called funcs"
	// model), falling back to data.getArch()->defaultfp. Gosleigh has no separate
	// evalfp_called, so the architecture default model (Funcdata.DefaultModel) is
	// the faithful source. Using data.GetFuncProto().Model() here is wrong: the
	// current function's own proto model may still be nil when this action fires
	// (e.g. for a call site created by a late BRANCHIND->CALLIND demotion), which
	// would leave the call site model-less and break return-value recovery.
	// C++ parity: coreaction.cc ActionDefaultParams::apply (evalfp selection).
	defaultModel := data.DefaultModel()

	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil {
			continue
		}
		if !fc.HasModel() {
			if fc.GetFuncdata() == nil {
				// Beyond Ghidra: no-ops without the hint source.
				fc.applyCalleePrototypeHint(data)
				fc.applyCalleeReturnHint(data)
			}
			if otherfunc := fc.GetFuncdata(); otherfunc != nil {
				if otherProto := otherfunc.GetFuncProto(); otherProto != nil {
					fc.Copy(otherProto)
					if !fc.IsModelLocked() && !fc.HasMatchingModel(defaultModel) {
						fc.SetModel(defaultModel)
					}
				}
			} else if hp := fc.hostProto; hp != nil {
				// The host knows the callee: take its prototype (copy), then
				// re-evaluate with the default model unless the callee's model
				// is locked. setModel keeps the copied extrapop when the
				// default's is unknown.
				// C++ parity: coreaction.cc ActionDefaultParams::apply copy
				// branch + FuncProto::copy/setModel; Java grabFromFunction sets
				// modellock only for a named (non-"unknown") convention.
				named := data.ModelByName(hp.Model)
				locked := named != nil
				if named == nil {
					named = defaultModel // UnknownProtoModel clones the default
				}
				fc.SetInternal(named, sharedTypeFactory.GetVoid())
				fc.SetExtraPop(hp.ExtraPop)
				fc.SetModelLock(locked)
				if !locked && !fc.HasMatchingModel(defaultModel) {
					fc.SetModel(defaultModel)
				}
				fc.applyHostLocks(data, hp)
			} else {
				fc.SetInternal(defaultModel, sharedTypeFactory.GetVoid())
			}
		}
		fc.InsertPcode(data)
	}
	return 0
}

// ActionInputPrototype finalizes recovered input parameters.
// C++ parity: coreaction.hh ActionInputPrototype
type ActionInputPrototype struct{ ActionBase }

var _ Action = (*ActionInputPrototype)(nil)

// NewActionInputPrototype constructs ActionInputPrototype.
// C++ parity: coreaction.hh ActionInputPrototype::ActionInputPrototype
func NewActionInputPrototype(group string) *ActionInputPrototype {
	act := &ActionInputPrototype{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "inputprototype", group)
	return act
}

// Clone clones ActionInputPrototype for the provided group list.
// C++ parity: coreaction.hh ActionInputPrototype::clone
func (a *ActionInputPrototype) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionInputPrototype(a.GetGroup())
}

// Apply finalizes the recovered input prototype.
//
// In C++ ActionInputPrototype (coreaction.cc:4718, fixateproto group) is the
// authoritative current-function input recovery: it runs once at the very end,
// after the full loop has converged and ActionSpacebase has materialized every
// stack input. Gosleigh's earlier ActionActiveParam (main loop) already recovers
// register parameters and locals, but it locks before ActionSpacebase runs, so a
// stack parameter that only appears later (e.g. [rsp+0x28]) is missed. Here we
// recover those missing stack inputs faithfully via the ParamListStandard input
// map on the fully materialized SSA -- exactly the storage model C++ uses.
// C++ parity: coreaction.cc ActionInputPrototype::apply
func (a *ActionInputPrototype) Apply(data *Funcdata) int {
	fp := data.GetFuncProto()
	if fp == nil {
		return 0
	}
	if sl := data.GetScopeLocal(); sl != nil {
		sl.clearCategory(SymbolFakeInput)
	}
	fp.ClearUnlockedInput()
	if !fp.IsInputLocked() {
		// A merged evaluation model is specialized to the component the
		// parameter trials select. C++ parity: FuncProto::resolveModel
		// (coreaction.cc:4742, fspec.cc:3767).
		if m := fp.Model(); m.IsMerged() {
			fp.SetModel(resolveFuncModel(data, m))
		}
		model := fp.Model()
		if model != nil {
			scope := data.GetScopeLocal()
			if scope != nil {
				scope.ResetLocalWindow()
			}
			// Build a fresh high-level view from the existing varnodes.
			if scope == nil {
				scope = NewScopeLocal(model)
				data.SetScopeLocal(scope)
			}
			scope.BuildFromVarnodes(data.GetVarnodeBank().AllVarnodes(), fp)
			fp.SetInputLocked(true)
		}
		data.ClearDeadVarnodes()
		demoteUnlockedParams(data, fp)
		addStackParamSymbols(data)
		return 0
	}
	// Gosleigh locks the input prototype in the main loop (ApplyActiveParamModel)
	// before stack inputs are visible; C++ resolves the merged model here, with
	// every input as a trial. Re-resolve so a stack parameter can still turn a
	// provisional __fastcall into __thiscall.
	// C++ parity: coreaction.cc ActionInputPrototype::apply -> resolveModel.
	if ev := data.EvalCurrentModel(); ev.IsMerged() && !fp.IsModelLocked() {
		fp.SetModel(resolveFuncModel(data, ev))
	}
	// The main-loop lock is provisional: C++ derives the input map here, from
	// the final inputs, so an input whose only use died since (MSVC's
	// "push ecx" frame slot) is no parameter. Re-derive from the current SSA.
	// C++ parity: coreaction.cc ActionInputPrototype::apply (unlocked branch).
	recoverMissingStackParams(data, fp)
	data.ClearDeadVarnodes()
	demoteUnlockedParams(data, fp)
	addStackParamSymbols(data)
	return 0
}

// addStackParamSymbols gives every recovered stack parameter a
// function_parameter Symbol, so a reference to its storage (&param_2)
// resolves to it once the fake-input symbols are gone.
// C++ parity: FuncProto::updateInputTypes -> ProtoStoreSymbol::setInput.
func addStackParamSymbols(data *Funcdata) {
	sl := data.GetScopeLocal()
	if sl == nil {
		return
	}
	for _, vn := range data.GetVarnodeBank().AllVarnodes() {
		if !vn.IsInput() || vn.Space() != sl.SpaceID() || !isAlreadyNamedParam(vn) {
			continue
		}
		if e := sl.FindOverlap(vn.Addr(), vn.Size()); e != nil {
			continue
		}
		// The parameter takes its variable's data-type (pieces.type =
		// vn->getHigh()->getType()).
		var ct Datatype
		if hv := vn.High(); hv != nil {
			ct = hv.Type()
		}
		if ct == nil {
			ct = vn.Type()
		}
		if ct == nil {
			ct = sharedTypeFactory.GetBase(vn.Size(), TYPE_UNKNOWN, "")
		}
		sym := NewSymbol("", ct)
		sym.SetFlags(VarnodeAddrTied)
		sym.SetCategory(SymbolFunctionParameter, -1)
		entry := NewSymbolEntry(sym, 0, vn.Addr(), vn.Size(), 0)
		sym.attachEntry(entry)
		sl.ext().entries = append(sl.ext().entries, entry)
	}
}

// ActionOutputPrototype finalizes the recovered return value.
// C++ parity: coreaction.hh ActionOutputPrototype
type ActionOutputPrototype struct{ ActionBase }

var _ Action = (*ActionOutputPrototype)(nil)

// NewActionOutputPrototype constructs ActionOutputPrototype.
// C++ parity: coreaction.hh ActionOutputPrototype::ActionOutputPrototype
func NewActionOutputPrototype(group string) *ActionOutputPrototype {
	act := &ActionOutputPrototype{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "outputprototype", group)
	return act
}

// Clone clones ActionOutputPrototype for the provided group list.
// C++ parity: coreaction.hh ActionOutputPrototype::clone
func (a *ActionOutputPrototype) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionOutputPrototype(a.GetGroup())
}

// Apply finalizes the recovered return value.
// C++ parity: coreaction.cc ActionOutputPrototype::apply
func (a *ActionOutputPrototype) Apply(data *Funcdata) int {
	fp := data.GetFuncProto()
	if fp == nil {
		return 0
	}
	out := fp.GetOutput()
	// A locked undefined type locks only the size: it floats to the returned
	// value's type. C++ parity: Symbol::checkSizeTypeLock +
	// FuncProto::updateOutputTypes (overrideSizeLockType).
	sizeLocked := fp.IsOutputLocked() && out != nil && out.Type() != nil && out.Type().Metatype() == TYPE_UNKNOWN
	if out != nil && out.Type() != nil && out.Type().Metatype() != TYPE_VOID && fp.IsOutputLocked() && !sizeLocked {
		return 0
	}
	var firstRet *Varnode
	for _, op := range data.GetPcodeOpBank().AllOps() {
		if op == nil || op.IsDead() || op.Code() != CPUI_RETURN {
			continue
		}
		for i := 1; i < op.NumInput(); i++ {
			if vn := op.Input(i); vn != nil {
				firstRet = vn
				break
			}
		}
		if firstRet != nil {
			break
		}
	}
	if firstRet == nil {
		fp.ClearUnlockedOutput()
		return 0
	}
	if sizeLocked {
		if addr, size, ok := fp.OutputStorage(); ok && (firstRet.Addr() != addr || firstRet.Size() != size) {
			return 0
		}
	}
	hv := fp.GetOutput()
	if hv == nil {
		hv = NewHighVariable("return")
		fp.SetOutput(hv)
	}
	// C++ parity: ActionOutputPrototype::apply only updates the output prototype TYPE
	// (FuncProto::updateOutputTypes) from the return Varnodes; it does NOT add them as
	// instances of the output HighVariable. Calling hv.AddInstance(firstRet) would steal
	// firstRet from its merged HighVariable -- breaking a loop-accumulator return where
	// the return value (a stack local) is merged with its loop-body register definition,
	// which then renders as a dead temp instead of writing back to the local.
	if dt := firstRet.HighTypeDefFacing(); dt != nil {
		hv.SetType(dt) // FuncProto::updateOutputTypes takes the high's type
	}
	return 0
}

// ActionExtraPopSetup defines formal links between stack-pointer values across calls.
// C++ parity: coreaction.hh ActionExtraPopSetup
type ActionExtraPopSetup struct{ ActionBase }

var _ Action = (*ActionExtraPopSetup)(nil)

// NewActionExtraPopSetup constructs ActionExtraPopSetup.
// C++ parity: coreaction.hh ActionExtraPopSetup::ActionExtraPopSetup
func NewActionExtraPopSetup(group string) *ActionExtraPopSetup {
	act := &ActionExtraPopSetup{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "extrapopsetup", group)
	return act
}

// Clone clones ActionExtraPopSetup for the provided group list.
// C++ parity: coreaction.hh ActionExtraPopSetup::clone
func (a *ActionExtraPopSetup) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionExtraPopSetup(a.GetGroup())
}

// Apply links the stack pointer across every call that disturbs it: a known
// extrapop becomes `sp = sp + extrapop` right after the call, an unknown one
// an INDIRECT before the call that ActionStackPtrFlow later solves.
//
// C++ takes the stack space from the Architecture at construction; Gosleigh
// builds the stack spacebase space per function on the default model, so it
// is read here at apply time.
// C++ parity: coreaction.cc ActionExtraPopSetup::apply (1437-1465).
func (a *ActionExtraPopSetup) Apply(data *Funcdata) int {
	if data == nil || data.DefaultModel() == nil || data.DefaultModel().StackSpace == nil {
		return 0 // No stack to speak of
	}
	point := data.DefaultModel().StackSpace.GetSpacebase(0)
	if point.Space == nil {
		return 0
	}
	sbAddr := address.Address{Space: point.Space, Offset: point.Offset}
	sbSize := point.Size
	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil || fc.GetExtraPop() == 0 {
			continue // Stack pointer is undisturbed
		}
		op := data.NewOp(2, fc.GetOp().Addr())
		data.NewVarnodeOut(sbSize, sbAddr, op)
		data.OpSetInput(op, data.NewVarnode(sbSize, sbAddr), 0)
		if ep := fc.GetExtraPop(); ep != ExtrapopUnknown {
			// We know exactly how the stack pointer is changed.
			fc.SetEffectiveExtraPop(ep)
			data.OpSetOpcode(op, CPUI_INT_ADD)
			data.OpSetInput(op, data.NewConstant(sbSize, uint64(int64(ep))), 1)
			data.OpInsertAfter(op, fc.GetOp())
		} else {
			data.OpSetOpcode(op, CPUI_INDIRECT)
			data.OpSetInput(op, data.NewVarnodeIop(fc.GetOp()), 1)
			data.OpInsertBefore(op, fc.GetOp())
		}
	}
	return 0
}

// ActionActiveParam determines active parameters for the current function.
// C++ parity: coreaction.hh ActionActiveParam
type ActionActiveParam struct{ ActionBase }

var _ Action = (*ActionActiveParam)(nil)

// NewActionActiveParam constructs ActionActiveParam.
// C++ parity: coreaction.hh ActionActiveParam::ActionActiveParam
func NewActionActiveParam(group string) *ActionActiveParam {
	act := &ActionActiveParam{}
	act.ActionBase = NewActionBase(act, 0, "activeparam", group)
	return act
}

// Clone clones ActionActiveParam for the provided group list.
// C++ parity: coreaction.hh ActionActiveParam::clone
func (a *ActionActiveParam) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionActiveParam(a.GetGroup())
}

// Apply resolves each CALL site's input parameters from its active-input trials,
// then recovers the current function's own parameters.
//
// The call-site loop is the faithful port of C++ ActionActiveParam::apply: for a
// call still in input recovery, the speculative inputs Heritage::guardCalls
// appended are classified (checkInputTrialUse), the pass counter advances until
// the model's maxpass is exhausted, and once fully checked the ParamList picks
// the formal map (deriveInputMap) and the CALL's input list is rewritten to
// exactly the surviving parameters (buildInputFromTrials).
//
// ApplyActiveParamModel afterwards is a Go-local addition with no C++ counterpart
// in this action: it recovers the *current* function's parameters, which C++ does
// later in ActionInputPrototype (fixateproto). It must run after the call loop --
// an entry parameter is only observably live once the call sites that consume it
// hold it as an argument.
// C++ parity: coreaction.cc ActionActiveParam::apply (1726-1772).
func (a *ActionActiveParam) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	// The checker reads the architecture's stack space, whether or not the
	// local scope exists yet. C++ parity: aliascheck.gather(&data,
	// data.getArch()->getStackSpace(),true).
	var aliascheck *aliasChecker
	if spc := data.stackSpace(); spc != nil {
		aliascheck = newAliasChecker(data, spc)
	} else if sl := data.GetScopeLocal(); sl != nil {
		aliascheck = newAliasChecker(data, sl.SpaceID())
	}
	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil || !fc.IsInputActive() {
			continue
		}
		activeinput := fc.GetActiveInput()
		// An indirect call is not trimmable until at least one simplification
		// pass has had a chance to deindirect it.
		trimmable := activeinput.NumPasses() > 0 || (fc.op != nil && fc.op.Code() != CPUI_CALLIND)
		if !activeinput.IsFullyChecked() {
			fc.checkInputTrialUse(data, aliascheck)
		}

		activeinput.FinishPass()
		if activeinput.NumPasses() > activeinput.MaxPass() {
			activeinput.MarkFullyChecked()
		} else {
			a.count++ // count a change: there is still work to do
		}
		if trimmable && activeinput.IsFullyChecked() {
			if activeinput.NeedsFinalCheck() {
				fc.finalInputCheck()
			}
			fc.ResolveModel(activeinput)
			fc.DeriveInputMap(activeinput)
			fc.buildInputFromTrials(data)
			fc.ClearActiveInput()
			a.count++
		}
	}
	return 0
}

// ActionCurrentInputs is Gosleigh's provisional recovery of the current
// function's own input parameters inside the main loop (ApplyActiveParamModel).
// C++ has no such main-loop action: its current-function inputs are derived
// once by ActionInputPrototype. It runs after dead code, so a dead phi over a
// free input register is gone before the inputs are fixed.
type ActionCurrentInputs struct{ ActionBase }

var _ Action = (*ActionCurrentInputs)(nil)

// NewActionCurrentInputs constructs ActionCurrentInputs.
func NewActionCurrentInputs(group string) *ActionCurrentInputs {
	act := &ActionCurrentInputs{}
	act.ActionBase = NewActionBase(act, 0, "currentinputs", group)
	return act
}

// Clone clones ActionCurrentInputs for the provided group list.
func (a *ActionCurrentInputs) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionCurrentInputs(a.GetGroup())
}

// Apply locks the current function's input prototype from its inputs.
func (a *ActionCurrentInputs) Apply(data *Funcdata) int {
	if data != nil && ApplyActiveParamModel(data) {
		a.count++
	}
	return 0
}

// ActionActiveReturn determines active return values for the current function.
// C++ parity: coreaction.hh ActionActiveReturn
type ActionActiveReturn struct{ ActionBase }

var _ Action = (*ActionActiveReturn)(nil)

// NewActionActiveReturn constructs ActionActiveReturn.
// C++ parity: coreaction.hh ActionActiveReturn::ActionActiveReturn
func NewActionActiveReturn(group string) *ActionActiveReturn {
	act := &ActionActiveReturn{}
	act.ActionBase = NewActionBase(act, 0, "activereturn", group)
	return act
}

// Clone clones ActionActiveReturn for the provided group list.
// C++ parity: coreaction.hh ActionActiveReturn::clone
func (a *ActionActiveReturn) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionActiveReturn(a.GetGroup())
}

// Apply recovers each CALL site's return value from its active-output trials.
// For a call whose output recovery is active, the INDIRECT-creation varnodes
// seeded by Heritage::guardCalls at the clobbered return register are collected
// (checkOutputTrialUse), the model picks which one is the formal output
// (deriveOutputMap), and that varnode is moved to be the CALL op's output
// (buildOutputFromTrials). Analysis is then turned off for the call.
//
// The current function's own return value is recovered separately by
// ActionReturnRecovery / ApplyGuardReturnsLive; this action handles only the
// sub-call outputs.
// C++ parity: coreaction.cc ActionActiveReturn::apply.
func (a *ActionActiveReturn) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}

	var creations map[*PcodeOp][]*PcodeOp
	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil || !fc.IsOutputActive() {
			continue
		}
		if creations == nil && fc.GetActiveOutput().NumTrials() != 0 {
			creations = outputCreations(data)
		}
		trialvn := fc.checkOutputTrialUse(creations[fc.op])
		fc.deriveOutputMap()
		fc.buildOutputFromTrials(data, trialvn)
		fc.ClearActiveOutput()
		a.count++
	}

	return 0
}

// ActionReturnRecovery determines the return value carrier for the current function.
// C++ parity: coreaction.hh ActionReturnRecovery
type ActionReturnRecovery struct{ ActionBase }

var _ Action = (*ActionReturnRecovery)(nil)

// NewActionReturnRecovery constructs ActionReturnRecovery.
// C++ parity: coreaction.hh ActionReturnRecovery::ActionReturnRecovery
func NewActionReturnRecovery(group string) *ActionReturnRecovery {
	act := &ActionReturnRecovery{}
	act.ActionBase = NewActionBase(act, 0, "returnrecovery", group)
	return act
}

// Clone clones ActionReturnRecovery for the provided group list.
// C++ parity: coreaction.hh ActionReturnRecovery::clone
func (a *ActionReturnRecovery) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionReturnRecovery(a.GetGroup())
}

// Apply determines the active return value from the current SSA graph.
// C++ parity: coreaction.cc ActionReturnRecovery::apply
func (a *ActionReturnRecovery) Apply(data *Funcdata) int {
	fp := data.GetFuncProto()
	if fp == nil {
		return 0
	}
	active := fp.GetActiveOutput()
	if active == nil {
		return 0
	}
	// RETURNs in the order they were created: the first one evaluated sets
	// a trial's IndCreateFormed/RemFormed flags. C++ parity: beginOp(CPUI_RETURN).
	for _, op := range data.GetPcodeOpBank().CodeList(CPUI_RETURN) {
		if op.IsDead() || op.HaltType() != 0 {
			continue
		}
		for i := 0; i < active.NumTrials(); i++ {
			trial := active.Trial(i)
			if trial.IsChecked() {
				continue
			}
			slot := int(trial.GetSlot())
			if slot >= op.NumInput() {
				continue
			}
			vn := op.Input(slot)
			ar := &ancestorRealistic{nestedPieces: data.ext.NestedPieceTrials}
			data.opUseNestedPieces = data.ext.NestedPieceTrials
			if ar.execute(op, slot, trial, false) &&
				data.ancestorOpUse(trimRecurseMax, vn, op, trial, 0, 0) {
				trial.MarkActive() // this varnode sees active use as a return value
			}
			data.opUseNestedPieces = false
			a.count++
		}
	}
	active.FinishPass()
	if active.NumPasses() > active.MaxPass() {
		active.MarkFullyChecked()
	}
	if active.IsFullyChecked() {
		fp.deriveOutputMap(active)
		for _, op := range data.GetPcodeOpBank().CodeList(CPUI_RETURN) {
			if op.IsDead() || op.HaltType() != 0 {
				continue
			}
			buildReturnOutput(active, op, data)
		}
		fp.ClearActiveOutput()
		a.count++
	}
	return 0
}

// ActionReturnSplit splits multi-entry return blocks into separate return paths.
// C++ parity: blockaction.hh ActionReturnSplit
type ActionReturnSplit struct{ ActionBase }

var _ Action = (*ActionReturnSplit)(nil)

// NewActionReturnSplit constructs ActionReturnSplit.
// C++ parity: blockaction.hh ActionReturnSplit::ActionReturnSplit
func NewActionReturnSplit(group string) *ActionReturnSplit {
	act := &ActionReturnSplit{}
	act.ActionBase = NewActionBase(act, 0, "returnsplit", group)
	return act
}

// Clone clones ActionReturnSplit for the provided group list.
// C++ parity: blockaction.hh ActionReturnSplit::clone
func (a *ActionReturnSplit) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionReturnSplit(a.GetGroup())
}

// isReturnSplitSplittable reports whether a RETURN block is simple enough to split.
// C++ parity: blockaction.cc ActionReturnSplit::isSplittable
func isReturnSplitSplittable(b *BlockBasic) bool {
	if b == nil {
		return false
	}
	for _, op := range b.Ops() {
		if op == nil {
			continue
		}
		switch op.Code() {
		case CPUI_MULTIEQUAL:
			continue
		case CPUI_COPY, CPUI_RETURN:
			for i := 0; i < op.NumInput(); i++ {
				in := op.Input(i)
				if in == nil {
					continue
				}
				if in.IsConstant() || in.IsAnnotation() {
					continue
				}
				if in.IsFree() {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

// returnSplitTask records one queued node split: the RETURN block to split and
// the in-edge index that moves to the duplicate. Splits are queued for every
// RETURN before any is applied, because gatherReturnGotos reads the structure
// graph (via getCopyMap) which nodeSplit's structureReset invalidates.
// C++ parity: the parallel splitedge / retnode vectors in ActionReturnSplit::apply.
type returnSplitTask struct {
	parent *BlockBasic
	edge   int
}

// gatherReturnGotos collects the structured BlockGoto/BlockIf wrappers that have
// a goto edge to the RETURN block parent, marking each. It walks up the
// structure tree from every predecessor's clone leaf (getCopyMap), matching a
// wrapper whose goto target resolves to parent.
// C++ parity: blockaction.cc ActionReturnSplit::gatherReturnGotos (2205).
func (a *ActionReturnSplit) gatherReturnGotos(parent *BlockBasic, vec *[]*FlowBlock) {
	for i := 0; i < parent.SizeIn(); i++ {
		bl := parent.getIn(i).GetCopyMap()
		for bl != nil {
			if !bl.isMark() {
				var ret *FlowBlock
				switch bl.Type() {
				case BlockGotoType:
					if bl.gotoPrints() {
						ret = bl.GotoTargetBlock()
					}
				case BlockIfType:
					// An if-goto block yields its target; a structural if (no
					// goto target) yields nil.
					ret = bl.GotoTargetBlock()
				}
				if ret != nil {
					ret = structuredGotoTargetBasic(ret)
					if ret == &parent.FlowBlock {
						bl.setMark()
						*vec = append(*vec, bl)
					}
				}
			}
			bl = bl.Parent()
		}
	}
}

// Apply splits shared RETURN blocks so each unstructured (goto) path gets its
// own return statement, restoring the distinct returned values a MULTIEQUAL had
// merged. C++ parity: blockaction.cc ActionReturnSplit::apply (2264).
func (a *ActionReturnSplit) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	if data.GetStructure().GetSize() == 0 {
		return 0 // Some other restructuring happened first
	}
	if data.GetBasicBlocks() == nil {
		return 0
	}

	var tasks []returnSplitTask
	for _, op := range data.GetPcodeOpBank().AllOps() {
		if op == nil || op.IsDead() || op.Code() != CPUI_RETURN {
			continue
		}
		parent := op.Parent()
		if parent == nil || parent.SizeIn() <= 1 {
			continue
		}
		if !isReturnSplitSplittable(parent) {
			continue
		}
		var gotoblocks []*FlowBlock
		a.gatherReturnGotos(parent, &gotoblocks)
		if len(gotoblocks) == 0 {
			continue
		}

		// splitedge will contain edges to be split, in the order they will be
		// split -- biggest index first, so removing an edge doesn't shift the
		// index of a remaining edge in the same block.
		splitcount := 0
		start := len(tasks)
		for i := parent.SizeIn() - 1; i >= 0; i-- {
			bl := parent.getIn(i).GetCopyMap()
			for bl != nil {
				if bl.isMark() {
					tasks = append(tasks, returnSplitTask{parent: parent, edge: i})
					bl = nil
					splitcount++
				} else {
					bl = bl.Parent()
				}
			}
		}

		for _, bl := range gotoblocks { // Clear our marks
			bl.clearMark()
		}

		// Can't split ALL in-edges (one must remain as the original block).
		if parent.SizeIn() == splitcount && len(tasks) > start {
			tasks = tasks[:len(tasks)-1]
		}
	}

	for _, t := range tasks {
		data.NodeSplit(t.parent, t.edge)
		a.count++
	}
	return 0
}

// ============================================================================
// Batch 12 real ports: ten Actions ported verbatim from coreaction.cc.
// Infrastructure-dependent paths are marked "TODO known mismatch" and skipped
// when the underlying helpers are not yet available on Gosleigh side.
// C++ reference file: ghidra-ref/.../decompile/cpp/coreaction.cc
// ============================================================================

// ActionConstantPtr promotes constant varnodes that look like global symbol
// pointers into spacebase references.
// C++ parity: coreaction.hh ActionConstantPtr
type ActionConstantPtr struct {
	ActionBase
	localcount int
}

var _ Action = (*ActionConstantPtr)(nil)

// NewActionConstantPtr constructs ActionConstantPtr.
// C++ parity: coreaction.hh ActionConstantPtr::ActionConstantPtr
func NewActionConstantPtr(group string) *ActionConstantPtr {
	act := &ActionConstantPtr{}
	act.ActionBase = NewActionBase(act, 0, "constantptr", group)
	return act
}

// Clone clones ActionConstantPtr for the provided group list.
// C++ parity: coreaction.hh ActionConstantPtr::clone
func (a *ActionConstantPtr) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionConstantPtr(a.GetGroup())
}

// Reset clears the local pass counter.
// C++ parity: coreaction.hh ActionConstantPtr::reset
func (a *ActionConstantPtr) Reset(_ *Funcdata) { a.localcount = 0 }

// Apply walks constant varnodes and tries to promote them to symbol references.
// C++ parity: coreaction.cc ActionConstantPtr::apply
//
// The Go port walks every eligible constant varnode, runs the same opcode
// filter as C++, marks the varnode as pointer-checked, and asks the local
// scope whether the constant corresponds to a known symbol via
// ScopeLocal::queryContainer. On a hit the varnode is stamped with the
// symbol's data-type and Funcdata.SpacebaseConstant rewrites the op into a
// PTRSUB(spacebase, encoded-offset) chain (see funcdata.cc spacebaseConstant
// L360 for the canonical form).
//
// TODO known mismatch: selectInferSpace is approximated as "iterate every
// processor-kind space the bank has seen, narrowest-match wins"; the C++
// path uses Architecture::inferPtrSpaces ordering. The PTRSUB rewrite uses
// the simplified equal-size branch only -- size-mismatched COPY rewrites
// (zext / subpiece) and the typelock push are not ported yet.
func (a *ActionConstantPtr) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	if !data.HasTypeRecoveryStarted() {
		return 0
	}
	if a.localcount >= 4 { // C++: ActionConstantPtr caps at 4 passes
		return 0
	}
	a.localcount++

	scope := data.GetScopeLocal()
	for _, vn := range data.GetVarnodeBank().AllVarnodes() {
		if vn == nil || !vn.IsConstant() {
			continue
		}
		if vn.Offset() == 0 { // Never promote constant zero to a spacebase.
			continue
		}
		if vn.HasAddlFlags(VarnodePtrCheck) {
			continue
		}
		if vn.HasNoDescend() {
			continue
		}
		if vn.IsSpaceBase() {
			continue
		}
		op := vn.LoneDescend()
		if op == nil {
			continue
		}
		slot := op.GetSlot(vn)
		if slot < 0 {
			continue
		}
		opc := op.Code()
		if opc == CPUI_PTRSUB || opc == CPUI_PTRADD {
			continue
		}
		if opc == CPUI_INT_ADD {
			other := op.Input(1 - slot)
			if other != nil && other.IsSpaceBase() {
				continue
			}
		}
		// Mark the varnode as checked BEFORE lookup to match the C++ ordering:
		// the flag must be sticky whether or not the lookup succeeds.
		vn.SetAddlFlags(VarnodePtrCheck)

		hit := false
		for _, sp := range candidatePointerSpaces(data, vn) {
			entry, rampoint := constPtrIsPointer(data, sp, vn, op, slot, scope)
			if entry == nil {
				continue
			}
			if dt := entry.GetSizedType(rampoint, vn.Size()); dt != nil {
				SetVarnodeType(vn, dt)
			}
			// C++ parity: coreaction.cc ActionConstantPtr::apply L1211.
			data.SpacebaseConstant(op, slot, entry.Symbol(), entry.Addr(), rampoint, vn.Offset(), vn.Size())
			a.count++
			hit = true
			break
		}
		// C++ parity: coreaction.cc ActionConstantPtr::apply L1212-1213 --
		// when we stamp a type onto an INT_ADD slot==1 constant, swap so the
		// canonical form keeps the constant on slot 1.
		if hit && op.Code() == CPUI_INT_ADD && slot == 1 {
			data.OpSwapInput(op, 0, 1)
		}
	}
	return 0
}

// candidatePointerSpaces returns the address spaces that ConstantPtr should
// probe for global symbols. The C++ path uses selectInferSpace + the arch
// default data space; here we walk every space the Funcdata bank has seen
// and keep only the processor-kind ones (RAM / data).
// C++ parity: Architecture::getDefaultDataSpace + selectInferSpace (subset)
func candidatePointerSpaces(data *Funcdata, vn *Varnode) []*address.Space {
	// A pointer type bound to a space of the constant's size picks it.
	// C++ parity: ActionConstantPtr::selectInferSpace (TypePointer::getSpace).
	if p, ok := vn.Type().(*Pointer); ok && p.SpaceName() != "" {
		for _, sp := range data.HeritageSpaces() {
			if sp.Name == p.SpaceName() && int32(sp.AddrSize) == vn.Size() {
				return []*address.Space{sp}
			}
		}
	}
	// The spaces a constant may point into: the default data space (the one
	// the function's code lives in).
	// C++ parity: Architecture::inferPtrSpaces (default data space only).
	if data == nil || data.baseAddr.Space == nil {
		return nil
	}
	return []*address.Space{data.baseAddr.Space}
}

// ActionConstbase injects architecture "uponentry" live-inject pcode and
// tracked-context constant varnodes at function entry.
// C++ parity: coreaction.hh ActionConstbase
type ActionConstbase struct{ ActionBase }

var _ Action = (*ActionConstbase)(nil)

// NewActionConstbase constructs ActionConstbase.
// C++ parity: coreaction.hh ActionConstbase::ActionConstbase
func NewActionConstbase(group string) *ActionConstbase {
	act := &ActionConstbase{}
	act.ActionBase = NewActionBase(act, 0, "constbase", group)
	return act
}

// Clone clones ActionConstbase for the provided group list.
// C++ parity: coreaction.hh ActionConstbase::clone
func (a *ActionConstbase) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionConstbase(a.GetGroup())
}

// Apply performs the function-entry live-inject + tracked-context COPY insertion.
// C++ parity: coreaction.cc ActionConstbase::apply
//
// The Go port mirrors the C++ control flow: bail when the basic-block list
// is empty, otherwise iterate the architecture tracked-context set and emit
// one COPY op per entry into the start block. Both the inject payload and
// the tracked-set query currently return empty collections, so the loops
// below execute zero times; this matches runtime behaviour while exercising
// every structural step.
//
// TODO known mismatch: PcodeInjectLibrary::getPayload + Funcdata::doLiveInject
// are not yet ported, so getInjectUponEntry below always returns -1.
// TODO known mismatch: Architecture::context->getTrackedSet is stubbed to
// return no entries. When it lands the inner loop emits the COPY pcode
// unchanged.
func (a *ActionConstbase) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	bg := data.GetBasicBlocks()
	if bg == nil || bg.GetSize() == 0 {
		return 0
	}
	startBlock := bg.GetBlock(0)
	if startBlock == nil {
		return 0
	}
	// Live-inject of "upon entry" payload. Stub returns -1 so the body is
	// skipped; kept to preserve the C++ shape.
	// C++ parity: coreaction.cc ActionConstbase::apply lines 687-691.
	if injectid := constbaseInjectUponEntryID(data); injectid >= 0 {
		// TODO known mismatch: pcodeinjectlib->getPayload + doLiveInject.
		_ = startBlock
	}

	// Each tracked register value becomes a COPY of the constant at the very
	// start of the entry block, so data-flow sees the register as known.
	// C++ parity: coreaction.cc ActionConstbase::apply lines 693-705.
	bb := asBasic(startBlock)
	if bb == nil {
		return 0
	}
	start := data.BaseAddr()
	if first := bb.FirstOp(); first != nil {
		start = first.Addr()
	}
	for _, ctx := range constbaseTrackedSet(data) {
		addr := address.Address{Space: ctx.Loc.Space, Offset: ctx.Loc.Offset}
		op := data.NewOp(1, start)
		data.NewVarnodeOut(int32(ctx.Loc.Size), addr, op)
		data.OpSetOpcode(op, CPUI_COPY)
		data.OpSetInput(op, data.NewConstant(int32(ctx.Loc.Size), ctx.Val), 0)
		data.OpInsertBegin(op, bb)
	}
	return 0
}

// constbaseInjectUponEntryID is the stubbed inject-payload id lookup.
// C++ parity: FuncProto::getInjectUponEntry
func constbaseInjectUponEntryID(_ *Funcdata) int {
	// TODO known mismatch: FuncProto::getInjectUponEntry not ported.
	return -1
}

// constbaseTrackedContext is the (loc, val) pair emitted as a COPY at the
// function entry block. One is produced per TrackedContext in the arch
// context set.
// C++ parity: context.hh TrackedContext
// TrackedContext is one register value known at the function entry.
type TrackedContext = constbaseTrackedContext

type constbaseTrackedContext struct {
	Loc VarnodeData
	Val uint64
}

// constbaseTrackedSet returns the architecture tracked-context set for the
// current function address.
// C++ parity: Architecture::context->getTrackedSet(data.getAddress())
// TODO known mismatch: the context-tracking subsystem is not yet ported;
// returns an empty slice so the outer loop iterates zero times.
func constbaseTrackedSet(data *Funcdata) []constbaseTrackedContext {
	return data.trackedSet
}

// SetTrackedSet installs the register values known at the function entry.
// C++ parity: ContextDatabase::getTrackedSet(fd address).
func (fd *Funcdata) SetTrackedSet(set []constbaseTrackedContext) { fd.trackedSet = set }

// TrackedReg builds one tracked-set entry.
func TrackedReg(loc VarnodeData, val uint64) constbaseTrackedContext {
	return constbaseTrackedContext{Loc: loc, Val: val}
}

// ActionDeindirect resolves CALLIND targets whose function pointer is a known
// constant / external reference / typed function pointer into a concrete CALL.
// C++ parity: coreaction.hh ActionDeindirect
type ActionDeindirect struct{ ActionBase }

var _ Action = (*ActionDeindirect)(nil)

// NewActionDeindirect constructs ActionDeindirect.
// C++ parity: coreaction.hh ActionDeindirect::ActionDeindirect
func NewActionDeindirect(group string) *ActionDeindirect {
	act := &ActionDeindirect{}
	act.ActionBase = NewActionBase(act, 0, "deindirect", group)
	return act
}

// Clone clones ActionDeindirect for the provided group list.
// C++ parity: coreaction.hh ActionDeindirect::clone
func (a *ActionDeindirect) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDeindirect(a.GetGroup())
}

// Apply walks CALLIND ops, strips COPY chains from input[0], and attempts to
// resolve each target into a concrete callee.
// C++ parity: coreaction.cc ActionDeindirect::apply
//
// The Go port performs the full C++ walk: for every CALLIND fc we peel COPY
// chains off input[0], then run three resolution attempts in order --
// external-ref lookup, constant-address lookup, and (when type recovery is
// on) typed function-pointer attachment. Each lookup routes through the
// new ScopeLocal.FindFunctionByAddress / QueryExternalRefFunction helpers
// and the FuncCallSpecs.Deindirect / ForceSet methods.
//
// TODO known mismatch: the helpers currently return nil because the global
// symbol table and function-pointer type machinery are not yet ported, so
// every CALLIND leaves the loop without a rewrite in practice. The
// structure matches C++ line-for-line so dropping in real tables later
// activates the full behaviour.
func (a *ActionDeindirect) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	scope := data.GetScopeLocal()
	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil || fc.op == nil {
			continue
		}
		op := fc.op
		if op.Code() != CPUI_CALLIND {
			continue
		}
		vn := op.Input(0)
		for vn != nil && vn.IsWritten() && vn.Def() != nil && vn.Def().Code() == CPUI_COPY {
			vn = vn.Def().Input(0)
		}
		if vn == nil {
			continue
		}
		// External reference branch.
		if vn.IsPersist() && vn.HasFlags(VarnodeExternRef) {
			// The host answers queryExternalRefFunction for the reference slot.
			if h := data.HostScope(); h != nil {
				if name, ok := h.QueryExternalRef(vn.Addr()); ok {
					// The host's description of the external function stands in
					// for the Funcdata shell queryExternalRefFunction returns; an
					// undescribed one has an unlocked prototype.
					hf, known := data.queryHostFunction(vn.Addr())
					if !known {
						hf = HostFunction{Name: name}
					}
					// The call prints through the function symbol found, in
					// its own scope. C++ parity: PrintC::opCall
					// (pushSymbolScope(fd->getSymbol())).
					if hf.Name != "" {
						name = hf.Name
					}
					fc.deindirectHost(data, hf, vn.Addr(), name)
					a.count++
					continue
				}
			}
			if scope != nil {
				if newfd := scope.QueryExternalRefFunction(vn.Addr()); newfd != nil {
					fc.Deindirect(data, newfd)
					a.count++
					continue
				}
			}
		} else if vn.IsConstant() {
			// Constant callee branch. C++ aligns the pointer to funcptr_align
			// before querying; the alignment helper is not ported so we use
			// the raw offset in the varnode's current space.
			// C++ parity: coreaction.cc ActionDeindirect::apply lines 1242-1258.
			// Assume the function is in the same space as the caller.
			sp := data.BaseAddr().Space
			if h := data.HostScope(); h != nil && sp != nil {
				codeaddr := address.Address{Space: sp, Offset: vn.Offset()}
				if hf, ok := data.queryHostFunction(codeaddr); ok {
					fc.deindirectHost(data, hf, codeaddr, hf.Name)
					a.count++
					continue
				}
			}
			if sp != nil && scope != nil {
				codeaddr := address.Address{Space: sp, Offset: vn.Offset()}
				if newfd := scope.FindFunctionByAddress(codeaddr); newfd != nil {
					fc.Deindirect(data, newfd)
					a.count++
					continue
				}
			}
		}
		if data.HasTypeRecoveryStarted() {
			// A function pointer whose type carries a prototype: apply it once
			// (an input lock marks it as applied).
			// C++ parity: coreaction.cc ActionDeindirect::apply (forceSet).
			if p, ok := op.Input(0).TypeReadFacing(op).(*Pointer); ok && p.Pointee() != nil && p.Pointee().Metatype() == TYPE_CODE {
				if hp := sharedTypeFactory.codeProto(p.Pointee()); hp != nil && !fc.IsInputLocked() {
					fc.forceSet(data, hp)
					a.count++
				}
			}
		}
	}
	return 0
}

// ActionDirectWrite taints varnodes reachable from legal function inputs so
// the later type recovery can tell genuine writes from artifact COPY chains.
// C++ parity: coreaction.hh ActionDirectWrite
type ActionDirectWrite struct {
	ActionBase
	propagateIndirect bool
}

var _ Action = (*ActionDirectWrite)(nil)

// NewActionDirectWrite constructs ActionDirectWrite with the propagate flag.
// C++ parity: coreaction.hh ActionDirectWrite::ActionDirectWrite
func NewActionDirectWrite(group string, propagate bool) *ActionDirectWrite {
	act := &ActionDirectWrite{propagateIndirect: propagate}
	act.ActionBase = NewActionBase(act, 0, "directwrite", group)
	return act
}

// Clone clones ActionDirectWrite for the provided group list.
// C++ parity: coreaction.hh ActionDirectWrite::clone
func (a *ActionDirectWrite) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDirectWrite(a.GetGroup(), a.propagateIndirect)
}

// Apply performs the two-phase DirectWrite labelling.
// C++ parity: coreaction.cc ActionDirectWrite::apply
func (a *ActionDirectWrite) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	bank := data.GetVarnodeBank()
	if bank == nil {
		return 0
	}
	fp := data.GetFuncProto()

	var worklist []*Varnode
	push := func(vn *Varnode) {
		vn.SetFlags(VarnodeDirectWrite)
		worklist = append(worklist, vn)
	}

	// Phase 1: collect legal inputs and auto-direct writes.
	for vn := range bank.byLocation {
		if vn == nil {
			continue
		}
		vn.ClearFlags(VarnodeDirectWrite)
		switch {
		case vn.IsInput():
			// C++ parity: coreaction.cc ActionDirectWrite::apply -- an input is
			// a legal direct write when it could be a parameter of this
			// function's model (possibleInputParam), not only once recovered.
			if vn.IsPersist() || vn.IsSpaceBase() {
				push(vn)
			} else if fp != nil && fp.PossibleInputParam(vn.Addr(), vn.Size()) {
				push(vn)
			}
		case vn.IsWritten():
			op := vn.Def()
			if op == nil {
				continue
			}
			if !op.IsMarker() {
				if vn.IsPersist() {
					push(vn)
					continue
				}
				if op.Code() == CPUI_COPY {
					if vn.IsStackStore() {
						invn := op.Input(0)
						if invn != nil && invn.IsWritten() && invn.Def() != nil && invn.Def().Code() == CPUI_COPY {
							invn = invn.Def().Input(0)
						}
						if invn != nil && invn.IsWritten() && invn.Def() != nil && invn.Def().IsMarker() {
							push(vn)
						}
					}
				} else if op.Code() != CPUI_PIECE && op.Code() != CPUI_SUBPIECE {
					push(vn)
				}
			} else if data.ext.FoldedStackCopies && op.Code() == CPUI_MULTIEQUAL && foldedStackCopy(vn) {
				// Beyond Ghidra (Extensions.FoldedStackCopies).
				push(vn)
			} else if !a.propagateIndirect && op.Code() == CPUI_INDIRECT {
				outvn := op.Output()
				if outvn != nil && op.NumInput() > 0 && op.Input(0) != nil {
					if op.Input(0).Addr() != outvn.Addr() {
						vn.SetFlags(VarnodeDirectWrite)
					} else if outvn.IsPersist() {
						vn.SetFlags(VarnodeDirectWrite)
					}
				}
			}
		default:
			// An INDIRECT's op reference lives in the IOP space in C++, not
			// the constant space, so it never seeds a direct write.
			if vn.IsConstant() && !vn.IsIndirectZero() && vn.GetIndirectCause() == nil {
				push(vn)
			}
		}
	}

	// Phase 2: propagate along assignment chains.
	for len(worklist) > 0 {
		vn := worklist[len(worklist)-1]
		worklist = worklist[:len(worklist)-1]
		for _, op := range vn.DescendIter() {
			if op == nil || !op.IsAssignment() {
				continue
			}
			dvn := op.Output()
			if dvn == nil || dvn.IsDirectWrite() {
				continue
			}
			dvn.SetFlags(VarnodeDirectWrite)
			if a.propagateIndirect || op.Code() != CPUI_INDIRECT || op.IsIndirectStore() {
				worklist = append(worklist, dvn)
			}
		}
	}
	return 0
}

// foldedStackCopy reports a stack MULTIEQUAL with an input moved (COPY,
// PIECE, SUBPIECE) from a marker-defined value at another stack address: a
// stack store of another variable's value that the rules folded into the
// MULTIEQUAL. The store itself was a direct write (the isStackStore COPY case
// above).
func foldedStackCopy(vn *Varnode) bool {
	if vn.Space() == nil || vn.Space().Kind != address.SpaceKindStack {
		return false
	}
	var moved func(v *Varnode, depth int) bool
	moved = func(v *Varnode, depth int) bool {
		if !v.IsWritten() || depth > 3 {
			return false
		}
		d := v.Def()
		if depth > 0 && d.IsMarker() {
			return v.Space() == vn.Space() && v.Offset() != vn.Offset()
		}
		switch d.Code() {
		case CPUI_COPY, CPUI_SUBPIECE:
			return moved(d.Input(0), depth+1)
		case CPUI_PIECE:
			return moved(d.Input(0), depth+1) || moved(d.Input(1), depth+1)
		}
		return false
	}
	op := vn.Def()
	for i := 0; i < op.NumInput(); i++ {
		if in := op.Input(i); in.IsWritten() && !in.Def().IsMarker() && moved(in, 0) {
			return true
		}
	}
	return false
}

// ActionFuncLink prepares each sub-function call for parameter recovery.
// C++ parity: coreaction.hh ActionFuncLink
type ActionFuncLink struct{ ActionBase }

var _ Action = (*ActionFuncLink)(nil)

// NewActionFuncLink constructs ActionFuncLink.
// C++ parity: coreaction.hh ActionFuncLink::ActionFuncLink
func NewActionFuncLink(group string) *ActionFuncLink {
	act := &ActionFuncLink{}
	act.ActionBase = NewActionBase(act, 0, "funclink", group)
	return act
}

// Clone clones ActionFuncLink for the provided group list.
// C++ parity: coreaction.hh ActionFuncLink::clone
func (a *ActionFuncLink) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionFuncLink(a.GetGroup())
}

// Apply runs funcLinkInput + funcLinkOutput for every call.
// C++ parity: coreaction.cc ActionFuncLink::apply
func (a *ActionFuncLink) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	size := data.NumCalls()
	for i := 0; i < size; i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil {
			continue
		}
		funcLinkInput(fc, data)
		funcLinkOutput(fc, data)
	}
	return 0
}

// funcLinkInput sets up stub varnodes / active-input recovery for a call.
// C++ parity: coreaction.cc ActionFuncLink::funcLinkInput
//
// The Go port follows the C++ decision tree: unlocked or varargs calls get
// an empty ParamActive seeded, locked calls walk every declared parameter
// (currently a structural traversal -- see TODO below), and finally the
// spacebase placeholder LOAD is appended via FuncCallSpecs.CreatePlaceholder
// when the prototype model declares a stack space. After the A23 upgrade
// the placeholder path is real: opStackLoad now drives a LOAD op into the
// CALL op's input list and the resulting Varnode carries the spacebase
// placeholder flag for RuleLoadPlaceholderClear to drop later.
//
// TODO known mismatch: per-parameter ParamActive trial registration plus
// the locked-input opStackLoad / register inlining are not yet ported. The
// loop below traverses the parameter list so a future helper can plug in
// without restructuring the caller.
func funcLinkInput(fc *FuncCallSpecs, data *Funcdata) {
	if fc == nil || data == nil {
		return
	}
	inputLocked := fc.IsInputLocked()
	varargs := fc.IsDotdotdot()
	spacebase := fc.GetSpacebase() // non-nil means we need a stackplaceholder

	if !inputLocked || varargs {
		fc.InitActiveInput()
	}
	if inputLocked && len(fc.lockedIn) > 0 {
		if !fc.linkLockedInputs(data, varargs) {
			spacebase = nil // a locked stack parameter is the placeholder
		}
	}
	if spacebase != nil {
		fc.CreatePlaceholder(data, spacebase)
	}
}

// funcLinkOutput wires up return-value recovery for a single call.
// C++ parity: coreaction.cc ActionFuncLink::funcLinkOutput
//
// The Go port mirrors the C++ three-step routine:
//  1. Unset any unexpected output Varnode on the CALL op.
//  2. If the output is locked, create the output Varnode (or defer for
//     stack returns) and optionally wrap it in a sign/zero extension.
//  3. Otherwise initialise an active-output ParamActive.
//
// TODO known mismatch: assumedOutputExtension / setStackOutputLock /
// opMarkCalculatedBool are not yet ported. The decision branches are
// preserved so the full flow activates without further restructuring.
func funcLinkOutput(fc *FuncCallSpecs, data *Funcdata) {
	if fc == nil || data == nil {
		return
	}
	callop := fc.op
	if callop == nil {
		return
	}
	if out := callop.Output(); out != nil {
		// Unexpected output on CALL op: remove it so return recovery can
		// reintroduce the correct varnode once it converges.
		data.OpUnsetOutput(callop)
	}
	if fc.IsOutputLocked() {
		fc.linkLockedOutput(data)
	} else {
		fc.InitActiveOutput()
	}
}

// ActionLaneDivide rewrites vector lane varnodes so each lane becomes an
// explicit varnode.
// C++ parity: coreaction.hh ActionLaneDivide
type ActionLaneDivide struct{ ActionBase }

var _ Action = (*ActionLaneDivide)(nil)

// NewActionLaneDivide constructs ActionLaneDivide.
// C++ parity: coreaction.hh ActionLaneDivide::ActionLaneDivide
func NewActionLaneDivide(group string) *ActionLaneDivide {
	act := &ActionLaneDivide{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "lanedivide", group)
	return act
}

// Clone clones ActionLaneDivide for the provided group list.
// C++ parity: coreaction.hh ActionLaneDivide::clone
func (a *ActionLaneDivide) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionLaneDivide(a.GetGroup())
}

// Apply iterates laned-access varnodes and splits them via TransformManager.
// C++ parity: coreaction.cc ActionLaneDivide::apply
//
// The Go port mirrors the C++ 3-mode loop exactly: for each mode (0..2) we
// walk every entry in Funcdata.beginLaneAccess, look up every varnode at
// the entry's storage location, and ask processLaneVarnode to split it.
// The outer loop exits early once a pass processes every storage without
// needing a rescan, matching the C++ "allStorageProcessed" gate.
//
// TODO known mismatch: the lane-access map is never populated because the
// .sla loader does not yet emit LanedRegister records. processLaneVarnode
// is stubbed to return false, so the 3-mode walker completes in zero-work
// passes and clears the map at the end. All control-flow structure is in
// place for the moment the loader catches up.
func (a *ActionLaneDivide) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	data.SetLanedRegGenerated()
	for mode := 0; mode < 3; mode++ {
		allStorageProcessed := true
		entries := data.BeginLaneAccess()
		for _, entry := range entries {
			laned := entry.Laned
			if laned == nil {
				continue
			}
			addr := entry.Loc.Address()
			sz := int32(entry.Loc.Size)
			// Walk the varnodes at (addr, sz) in location order; a successful
			// split rewrites the set, so the walk restarts from the beginning.
			allVarnodesProcessed := true
			for restart := true; restart; {
				restart = false
				for _, vn := range data.varnodesAtLoc(addr, sz) {
					if vn.HasNoDescend() {
						continue
					}
					if processLaneVarnode(data, vn, laned, mode) {
						a.count++
						allVarnodesProcessed = true
						restart = true
						break
					}
					allVarnodesProcessed = false
				}
			}
			if !allVarnodesProcessed {
				allStorageProcessed = false
			}
		}
		if allStorageProcessed {
			break
		}
	}
	data.ClearLanedAccessMap()
	return 0
}

// varnodesAtLoc lists the live Varnodes of exactly (addr, sz) in
// VarnodeLocSet order. C++ parity: Funcdata::beginLoc(sz,addr)/endLoc.
func (fd *Funcdata) varnodesAtLoc(addr address.Address, sz int32) []*Varnode {
	return fd.vbank.LocExact(addr, sz)
}

// ActionLikelyTrash zeroes out reads of register locations that the compiler
// wrote only as a side-effect (e.g. x86 "push ecx" to reserve stack).
// C++ parity: coreaction.hh ActionLikelyTrash
type ActionLikelyTrash struct{ ActionBase }

var _ Action = (*ActionLikelyTrash)(nil)

// NewActionLikelyTrash constructs ActionLikelyTrash.
// C++ parity: coreaction.hh ActionLikelyTrash::ActionLikelyTrash
func NewActionLikelyTrash(group string) *ActionLikelyTrash {
	act := &ActionLikelyTrash{}
	act.ActionBase = NewActionBase(act, 0, "likelytrash", group)
	return act
}

// Clone clones ActionLikelyTrash for the provided group list.
// C++ parity: coreaction.hh ActionLikelyTrash::clone
func (a *ActionLikelyTrash) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionLikelyTrash(a.GetGroup())
}

// likelyTrashCountMarks matches coreaction.cc ActionLikelyTrash::countMarks.
// C++ parity: coreaction.cc ActionLikelyTrash::countMarks
func likelyTrashCountMarks(op *PcodeOp) uint32 {
	var n uint32
	for i := 0; i < op.NumInput(); i++ {
		vn := op.Input(i)
		for vn != nil {
			if vn.IsMark() {
				n++
				break
			}
			if !vn.IsWritten() {
				break
			}
			def := vn.Def()
			if def == op { // Looped all the way around
				n++
				break
			}
			if def.Code() != CPUI_INDIRECT { // Chain up through INDIRECTs
				break
			}
			vn = def.Input(0)
		}
	}
	return n
}

// likelyTrashTrace matches ActionLikelyTrash::traceTrash: returns true when
// every downstream reader of vn treats it as trash (can be zeroed).
// C++ parity: coreaction.cc ActionLikelyTrash::traceTrash
func likelyTrashTrace(vn *Varnode, indlist *[]*PcodeOp) bool {
	var markedVn []*Varnode
	var allroutes []*PcodeOp
	vn.SetMark()
	markedVn = append(markedVn, vn)
	traced := 0
	istrash := true
	for traced < len(markedVn) && istrash {
		cur := markedVn[traced]
		traced++
		for _, op := range cur.DescendIter() {
			if op == nil {
				continue
			}
			outvn := op.Output()
			switch op.Code() {
			case CPUI_INDIRECT:
				if outvn != nil && outvn.IsPersist() {
					istrash = false
				} else if op.IsIndirectStore() {
					if outvn != nil && !outvn.IsMark() {
						outvn.SetMark()
						markedVn = append(markedVn, outvn)
					}
				} else {
					*indlist = append(*indlist, op)
				}
			case CPUI_SUBPIECE:
				if outvn != nil && outvn.IsPersist() {
					istrash = false
				} else if outvn != nil && !outvn.IsMark() {
					outvn.SetMark()
					markedVn = append(markedVn, outvn)
				}
			case CPUI_MULTIEQUAL, CPUI_PIECE:
				if outvn != nil && outvn.IsPersist() {
					istrash = false
					break
				}
				if !op.HasFlag(PcodeOpMark) {
					op.SetFlag(PcodeOpMark)
					allroutes = append(allroutes, op)
				}
				nm := likelyTrashCountMarks(op)
				if int(nm) == op.NumInput() && outvn != nil && !outvn.IsMark() {
					outvn.SetMark()
					markedVn = append(markedVn, outvn)
				}
			case CPUI_INT_AND:
				if op.Input(1) != nil && op.Input(1).IsConstant() {
					val := op.Input(1).Offset()
					sz := uint(op.Input(1).Size())
					mask := uint64(^uint64(0)) >> (64 - sz*8)
					if val == ((mask<<8)&mask) || val == ((mask<<16)&mask) || val == ((mask<<32)&mask) {
						*indlist = append(*indlist, op)
						break
					}
				}
				istrash = false
			default:
				istrash = false
			}
			if !istrash {
				break
			}
		}
	}
	for _, op := range allroutes {
		if op.Output() == nil || !op.Output().IsMark() {
			istrash = false
		}
		op.ClearFlag(PcodeOpMark)
	}
	for _, v := range markedVn {
		v.ClearMark()
	}
	return istrash
}

// Apply rewrites each likely-trash reader to a zero constant and marks the
// underlying INDIRECTs as creations.
// C++ parity: coreaction.cc ActionLikelyTrash::apply
//
// The Go port matches the C++ loop exactly: walk every entry on the
// FuncProto trash list, look up the covered input varnode via
// Funcdata.FindCoveredInput, skip locked varnodes, and when traceTrash
// proves the value is effectively unused rewrite each downstream INDIRECT
// or masking INT_AND into a zero constant (marking INDIRECTs as indirect
// creations).
func (a *ActionLikelyTrash) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	fp := data.GetFuncProto()
	if fp == nil {
		return 0
	}
	var indlist []*PcodeOp
	for _, vdata := range fp.TrashBegin() {
		vn := data.FindCoveredInput(int32(vdata.Size), vdata.Address())
		if vn == nil {
			continue
		}
		if vn.IsTypeLock() || vn.IsNameLock() {
			continue
		}
		indlist = indlist[:0]
		if !likelyTrashTrace(vn, &indlist) {
			continue
		}
		for _, op := range indlist {
			if op == nil {
				continue
			}
			switch op.Code() {
			case CPUI_INDIRECT:
				if out := op.Output(); out != nil {
					zero := data.NewConstant(out.Size(), 0)
					data.OpSetInput(op, zero, 0)
				}
				data.MarkIndirectCreation(op, false)
			case CPUI_INT_AND:
				if op.NumInput() >= 2 && op.Input(1) != nil {
					zero := data.NewConstant(op.Input(1).Size(), 0)
					data.OpSetInput(op, zero, 1)
				}
			}
			a.count++
		}
	}
	return 0
}

// ActionMultiCse removes redundant MULTIEQUAL ops that share inputs.
// C++ parity: coreaction.hh ActionMultiCse
type ActionMultiCse struct{ ActionBase }

var _ Action = (*ActionMultiCse)(nil)

// NewActionMultiCse constructs ActionMultiCse.
// C++ parity: coreaction.hh ActionMultiCse::ActionMultiCse
func NewActionMultiCse(group string) *ActionMultiCse {
	act := &ActionMultiCse{}
	act.ActionBase = NewActionBase(act, 0, "multicse", group)
	return act
}

// Clone clones ActionMultiCse for the provided group list.
// C++ parity: coreaction.hh ActionMultiCse::clone
func (a *ActionMultiCse) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionMultiCse(a.GetGroup())
}

// multiCsePreferredOutput reports whether out2 should survive in place of
// out1: the one read by a RETURN, then addrtied over register over unique.
// C++ parity: coreaction.cc ActionMultiCse::preferredOutput
func multiCsePreferredOutput(out1, out2 *Varnode) bool {
	for _, op := range out1.DescendIter() {
		if op.Code() == CPUI_RETURN {
			return false
		}
	}
	for _, op := range out2.DescendIter() {
		if op.Code() == CPUI_RETURN {
			return true
		}
	}
	if !out1.IsAddrTied() {
		if out2.IsAddrTied() {
			return true
		}
		if out1.Space() != nil && out1.Space().IsUnique() && (out2.Space() == nil || !out2.Space().IsUnique()) {
			return true
		}
	}
	return false
}

// multiCseThruCopy looks through a COPY, allowing for differences in copy
// propagation between otherwise equal MULTIEQUAL inputs.
func multiCseThruCopy(vn *Varnode) *Varnode {
	if vn.IsWritten() && vn.Def().Code() == CPUI_COPY {
		return vn.Def().Input(0)
	}
	return vn
}

// multiCseFindMatch finds a MULTIEQUAL before target in bl that reads in and
// is functionally equal to target.
// C++ parity: coreaction.cc ActionMultiCse::findMatch
func multiCseFindMatch(bl *BlockBasic, target *PcodeOp, in *Varnode) *PcodeOp {
	for _, op := range bl.opSlice() {
		if op == target { // Caught up with target, nothing else before it
			break
		}
		numinput := op.NumInput()
		i := 0
		for ; i < numinput; i++ {
			if multiCseThruCopy(op.Input(i)) == in {
				break
			}
		}
		if i == numinput {
			continue
		}
		j := 0
		for ; j < numinput; j++ {
			in1 := multiCseThruCopy(op.Input(j))
			in2 := multiCseThruCopy(target.Input(j))
			if in1 == in2 {
				continue
			}
			if functionalEqualityLevel(in1, in2, make([]*Varnode, 2), make([]*Varnode, 2)) != 0 {
				break
			}
		}
		if j == numinput { // We have found a redundancy
			return op
		}
	}
	return nil
}

// multiCseProcessBlock removes one redundant pair of MULTIEQUALs sharing an
// input at the top of bl.
// C++ parity: coreaction.cc ActionMultiCse::processBlock
func (a *ActionMultiCse) multiCseProcessBlock(data *Funcdata, bl *BlockBasic) bool {
	var vnlist []*Varnode
	var targetop, pairop *PcodeOp
	for _, op := range bl.opSlice() {
		opc := op.Code()
		if opc == CPUI_COPY {
			continue
		}
		if opc != CPUI_MULTIEQUAL {
			break
		}
		vnpos := len(vnlist)
		numinput := op.NumInput()
		i := 0
		for ; i < numinput; i++ {
			vn := multiCseThruCopy(op.Input(i)) // Some copies may not propagate into MULTIEQUAL
			vnlist = append(vnlist, vn)
			if vn.IsMark() { // Seen this varnode before
				if pairop = multiCseFindMatch(bl, op, vn); pairop != nil {
					break
				}
			}
		}
		if i < numinput {
			targetop = op
			break
		}
		for _, vn := range vnlist[vnpos:] {
			vn.SetMark()
		}
	}
	for _, vn := range vnlist {
		vn.ClearMark()
	}
	if targetop == nil {
		return false
	}
	out1, out2 := pairop.Output(), targetop.Output()
	if multiCsePreferredOutput(out1, out2) {
		data.TotalReplace(out1, out2) // Keep targetop and out2
		data.OpDestroy(pairop)
	} else {
		data.TotalReplace(out2, out1)
		data.OpDestroy(targetop)
	}
	a.count++
	return true
}

// Apply runs multiCseProcessBlock on every basic block until stable.
// C++ parity: coreaction.cc ActionMultiCse::apply
func (a *ActionMultiCse) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	bg := data.GetBasicBlocks()
	if bg == nil {
		return 0
	}
	for i := 0; i < bg.GetSize(); i++ {
		bb, ok := bg.GetBlock(i).Concrete().(*BlockBasic)
		if !ok || bb == nil {
			continue
		}
		for a.multiCseProcessBlock(data, bb) {
		}
	}
	return 0
}

// ActionParamDouble reconciles CONCAT ops at call sites with double-precision
// parameter trials.
// C++ parity: coreaction.hh ActionParamDouble
type ActionParamDouble struct{ ActionBase }

var _ Action = (*ActionParamDouble)(nil)

// NewActionParamDouble constructs ActionParamDouble.
// C++ parity: coreaction.hh ActionParamDouble::ActionParamDouble
func NewActionParamDouble(group string) *ActionParamDouble {
	act := &ActionParamDouble{}
	act.ActionBase = NewActionBase(act, 0, "paramdouble", group)
	return act
}

// Clone clones ActionParamDouble for the provided group list.
// C++ parity: coreaction.hh ActionParamDouble::clone
func (a *ActionParamDouble) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionParamDouble(a.GetGroup())
}

// Apply walks active-input calls and splits/joins CONCAT pieces when the
// FuncCallSpecs agrees.
// C++ parity: coreaction.cc ActionParamDouble::apply
//
// The Go port matches the three-part C++ routine. For each call we:
//  1. If input-active: walk every ParamTrial, look for CONCAT-piece params
//     on the stack, and call checkInputSplit to see if the ABI allows
//     splitting the trial into halves. If so, insert the pieces into the
//     call op slot list.
//  2. Else if unlocked and double-precision is on: scan adjacent op slots
//     for SplitVarnode hi/lo pairs and call checkInputJoin to collapse
//     them into the combined whole.
//  3. Function-level: for locked params whose datatype is isPrimitiveWhole,
//     find SUBPIECE decomposition uses and tag them with precis-lo / hi.
//
// TODO known mismatch: checkInputSplit / checkInputJoin are stubbed to
// return false and IsDoublePrecisOn is stubbed to false, so steps 1 and 2
// never rewrite in practice. Step 3 needs Datatype.isPrimitiveWhole which
// is not ported. The structure of the loops is preserved so enabling the
// stubs activates the full behaviour.
func (a *ActionParamDouble) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil || fc.op == nil {
			continue
		}
		op := fc.op
		if fc.IsInputActive() {
			active := fc.GetActiveInput()
			if active == nil {
				continue
			}
			for j := 0; j < active.NumTrials(); j++ {
				trial := active.Trial(j)
				if trial == nil || trial.IsChecked() || trial.IsUnref() {
					continue
				}
				spc := trial.GetAddress().Space
				if spc == nil || spc.Kind != address.SpaceKindStack {
					continue
				}
				slot := int(trial.GetSlot())
				if slot < 0 || slot >= op.NumInput() {
					continue
				}
				vn := op.Input(slot)
				if vn == nil || !vn.IsWritten() {
					continue
				}
				concatop := vn.Def()
				if concatop == nil || concatop.Code() != CPUI_PIECE {
					continue
				}
				if !fc.HasModel() {
					continue
				}
				mostvn := concatop.Input(0)
				leastvn := concatop.Input(1)
				if mostvn == nil || leastvn == nil {
					continue
				}
				// Beyond Ghidra (Extensions.StaleStackArgBytes, x64 8-byte slots only:
				// on x86-32 a PIECE of two 4-byte slots is two arguments): the low bytes
				// of the slot are written right before the call and the high
				// bytes come from elsewhere (a wider earlier argument in the
				// same slot): the argument is the low bytes.
				if data.ext.StaleStackArgBytes && !spc.BigEndian && spc.AddrSize == 8 && staleHighPiece(data, op, mostvn, leastvn) {
					trial.shrinkLow(leastvn.Size())
					data.OpSetInput(op, leastvn, slot)
					a.count++
					continue
				}
				splitsize := leastvn.Size()
				if spc.BigEndian {
					splitsize = mostvn.Size()
				}
				if fc.CheckInputSplit(trial.GetAddress(), trial.GetSize(), splitsize) {
					active.SplitTrial(j, splitsize)
					if spc.BigEndian {
						data.OpInsertInput(op, mostvn, slot)
						data.OpSetInput(op, leastvn, slot+1)
					} else {
						data.OpInsertInput(op, leastvn, slot)
						data.OpSetInput(op, mostvn, slot+1)
					}
					a.count++
					j--
				}
			}
		} else if !fc.IsInputLocked() && data.IsDoublePrecisOn() {
			// Scan adjacent slots for SplitVarnode hi/lo pairs.
			max := op.NumInput() - 1
			for j := 1; j < max; j++ {
				vn1 := op.Input(j)
				vn2 := op.Input(j + 1)
				if vn1 == nil || vn2 == nil {
					continue
				}
				var whole SplitVarnode
				var isslothi bool
				switch {
				case whole.InHandHi(vn1):
					if whole.GetLo() != vn2 {
						continue
					}
					isslothi = true
				case whole.InHandLo(vn1):
					if whole.GetHi() != vn2 {
						continue
					}
					isslothi = false
				default:
					continue
				}
				if fc.CheckInputJoin(j, isslothi, vn1, vn2) {
					data.OpSetInput(op, whole.GetWhole(), j)
					data.OpRemoveInput(op, j+1)
					fc.DoInputJoin(data, j, isslothi)
					max = op.NumInput() - 1
					a.count++
				}
			}
		}
	}
	// Locked parameters split only into hi and lo halves are double-precision
	// wholes. A locked parameter is the type-locked input Varnode at its
	// storage (C++: findVarnodeInput(type size, param address)).
	// C++ parity: coreaction.cc ActionParamDouble::apply lines 1668-1723.
	if data.IsDoublePrecisOn() {
		minDoubleSize := int32(0)
		if cs := data.BaseAddr().Space; cs != nil {
			minDoubleSize = int32(cs.AddrSize) // AddrSpaceManager::getDefaultSize
		}
		var inputs []*Varnode
		for vn := range data.GetVarnodeBank().byLocation {
			if vn.IsInput() {
				inputs = append(inputs, vn)
			}
		}
		for _, vn := range inputs {
			if vn == nil || !vn.IsInput() || !vn.IsTypeLock() || vn.Type() == nil {
				continue
			}
			if !isPrimitiveWhole(vn.Type()) || vn.Type().Size() != vn.Size() || vn.Size() < minDoubleSize {
				continue
			}
			halfSize := vn.Size() / 2
			var lovec, hivec []*Varnode
			otherUse := false
			for _, subop := range vn.DescendIter() {
				if subop.Code() != CPUI_SUBPIECE {
					continue
				}
				outvn := subop.Output()
				if outvn.Size() != halfSize {
					continue
				}
				switch subop.Input(1).Offset() {
				case 0:
					lovec = append(lovec, outvn)
				case uint64(halfSize):
					hivec = append(hivec, outvn)
				default:
					otherUse = true
				}
				if otherUse {
					break
				}
			}
			if otherUse || len(lovec) == 0 || len(hivec) == 0 {
				continue
			}
			for _, piece := range lovec {
				if !piece.IsPrecisLo() {
					piece.SetPrecisLo()
					a.count++
				}
			}
			for _, piece := range hivec {
				if !piece.IsPrecisHi() {
					piece.SetPrecisHi()
					a.count++
				}
			}
		}
	}
	return 0
}

// ActionRestructureVarnode rebuilds the local symbol map from discovered
// varnodes and protects switch paths from INDIRECT collapse.
// C++ parity: coreaction.hh ActionRestructureVarnode
type ActionRestructureVarnode struct {
	ActionBase
	numpass int
}

var _ Action = (*ActionRestructureVarnode)(nil)

// NewActionRestructureVarnode constructs ActionRestructureVarnode.
// C++ parity: coreaction.hh ActionRestructureVarnode::ActionRestructureVarnode
func NewActionRestructureVarnode(group string) *ActionRestructureVarnode {
	act := &ActionRestructureVarnode{}
	act.ActionBase = NewActionBase(act, 0, "restructure_varnode", group)
	return act
}

// Clone clones ActionRestructureVarnode for the provided group list.
// C++ parity: coreaction.hh ActionRestructureVarnode::clone
func (a *ActionRestructureVarnode) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionRestructureVarnode(a.GetGroup())
}

// Reset clears the local pass counter.
// C++ parity: coreaction.hh ActionRestructureVarnode::reset
func (a *ActionRestructureVarnode) Reset(_ *Funcdata) { a.numpass = 0 }

// restructureIsCopyConstant returns true for a constant or COPY-of-constant.
// C++ parity: coreaction.cc ActionRestructureVarnode::isCopyConstant
func restructureIsCopyConstant(vn *Varnode) bool {
	if vn == nil {
		return false
	}
	if vn.IsConstant() {
		return true
	}
	if !vn.IsWritten() {
		return false
	}
	def := vn.Def()
	if def == nil || def.Code() != CPUI_COPY {
		return false
	}
	src := def.Input(0)
	return src != nil && src.IsConstant()
}

// restructureIsDelayedConstant returns true when vn will collapse to a
// constant after one more round of simplification.
// C++ parity: coreaction.cc ActionRestructureVarnode::isDelayedConstant
func restructureIsDelayedConstant(vn *Varnode) bool {
	if vn == nil {
		return false
	}
	if vn.IsConstant() {
		return true
	}
	if !vn.IsWritten() {
		return false
	}
	def := vn.Def()
	if def == nil {
		return false
	}
	switch def.Code() {
	case CPUI_COPY:
		src := def.Input(0)
		return src != nil && src.IsConstant()
	case CPUI_INT_ADD:
		if def.NumInput() < 2 {
			return false
		}
		return restructureIsCopyConstant(def.Input(0)) && restructureIsCopyConstant(def.Input(1))
	}
	return false
}

// restructureProtectSwitchPathIndirects marks the first INDIRECT on the
// branch-target data-flow path as "do not collapse", so the switch value is
// preserved for jump-table recovery.
// C++ parity: coreaction.cc ActionRestructureVarnode::protectSwitchPathIndirects
func restructureProtectSwitchPathIndirects(op *PcodeOp) {
	if op == nil || op.NumInput() == 0 {
		return
	}
	var lastIndirect *PcodeOp
	cur := op.Input(0)
	for cur != nil && cur.IsWritten() {
		curOp := cur.Def()
		if curOp == nil {
			return
		}
		et := curOp.EvalType()
		if et&(PcodeOpBinary|PcodeOpTernary) != 0 {
			if curOp.NumInput() > 1 {
				if restructureIsDelayedConstant(curOp.Input(1)) {
					cur = curOp.Input(0)
					continue
				}
				if restructureIsDelayedConstant(curOp.Input(0)) {
					cur = curOp.Input(1)
					continue
				}
				return
			}
			cur = curOp.Input(0)
			continue
		}
		if et&PcodeOpUnary != 0 {
			cur = curOp.Input(0)
			continue
		}
		switch curOp.Code() {
		case CPUI_INDIRECT:
			lastIndirect = curOp
			cur = curOp.Input(0)
		case CPUI_LOAD:
			if curOp.NumInput() > 1 {
				cur = curOp.Input(1)
			} else {
				return
			}
		case CPUI_MULTIEQUAL:
			for i := 0; i < curOp.NumInput(); i++ {
				piece := curOp.Input(i)
				if piece == nil || !piece.IsWritten() {
					continue
				}
				inOp := piece.Def()
				if inOp != nil && inOp.Code() == CPUI_INDIRECT {
					inOp.SetAdditionalFlag(PcodeOpNoIndirectCollapse)
					break
				}
			}
			return
		default:
			return
		}
	}
	if cur == nil || !cur.IsConstant() {
		return
	}
	if lastIndirect != nil {
		lastIndirect.SetAdditionalFlag(PcodeOpNoIndirectCollapse)
	}
}

// restructureProtectSwitchPaths walks every BRANCHIND and runs the protector.
// C++ parity: coreaction.cc ActionRestructureVarnode::protectSwitchPaths
func restructureProtectSwitchPaths(data *Funcdata) {
	bg := data.GetBasicBlocks()
	if bg == nil {
		return
	}
	for i := 0; i < bg.GetSize(); i++ {
		bb, ok := bg.GetBlock(i).Concrete().(*BlockBasic)
		if !ok || bb == nil {
			continue
		}
		last := bb.LastOp()
		if last == nil || last.Code() != CPUI_BRANCHIND {
			continue
		}
		restructureProtectSwitchPathIndirects(last)
	}
}

// Apply drives ScopeLocal::restructureVarnode and switch-path protection.
// C++ parity: coreaction.cc ActionRestructureVarnode::apply
// TODO known mismatch: ScopeLocal::restructureVarnode is partial -- the Go
// port runs the alias/overlap walk but does not yet rebuild every SymbolEntry
// from the Varnode footprint (database.cc ScopeLocal::restructureVarnode).
// Jumptable-recovery-on mode is not yet distinguished from normal runs
// (funcdata.hh Funcdata::isJumptableRecoveryOn), so protectSwitchPaths is
// always enabled like the unconditional fallback arm.
func (a *ActionRestructureVarnode) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	sl := data.GetScopeLocal()
	// Every function has its local scope, however its prototype was set (a
	// host-locked prototype included). C++ parity: Funcdata constructor
	// (localmap = new ScopeLocal).
	if sl == nil {
		if fp := data.GetFuncProto(); fp != nil && fp.Model() != nil {
			sl = NewScopeLocal(fp.Model())
			data.SetScopeLocal(sl)
		}
	}
	aliasyes := a.numpass != 0
	if sl != nil {
		sl.RestructureVarnode(data, aliasyes)
	}
	if data.SyncVarnodesWithSymbols(sl, false, aliasyes) {
		a.count++
	}
	if data.IsJumptableRecoveryOn() {
		restructureProtectSwitchPaths(data)
	}
	a.numpass++
	return 0
}

// ---------------------------------------------------------------------------
// ActionShadowVar -- REAL
// ---------------------------------------------------------------------------

// ActionShadowVar collapses two MULTIEQUAL ops in the same block header that
// share identical inputs: the second is rewritten as a COPY of the first.
// C++ parity: coreaction.hh ActionShadowVar; coreaction.cc ActionShadowVar::apply
type ActionShadowVar struct {
	ActionBase
}

var _ Action = (*ActionShadowVar)(nil)

// NewActionShadowVar constructs ActionShadowVar.
// C++ parity: coreaction.hh ActionShadowVar::ActionShadowVar
func NewActionShadowVar(group string) *ActionShadowVar {
	act := &ActionShadowVar{}
	act.ActionBase = NewActionBase(act, 0, "shadowvar", group)
	return act
}

// Clone clones ActionShadowVar for the provided group list.
// C++ parity: coreaction.hh ActionShadowVar::clone
func (a *ActionShadowVar) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionShadowVar(a.GetGroup())
}

// Apply folds shadow MULTIEQUALs in each basic block's header.
// C++ parity: coreaction.cc ActionShadowVar::apply
func (a *ActionShadowVar) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	bg := data.GetBasicBlocks()
	if bg == nil {
		return 0
	}
	for i := 0; i < bg.GetSize(); i++ {
		fb := bg.GetBlock(i)
		if fb == nil {
			continue
		}
		bb, ok := fb.Concrete().(*BlockBasic)
		if !ok || bb == nil || bb.EmptyOp() {
			continue
		}
		// Gather MULTIEQUAL ops located at the block's starting address.
		// C++ parity: the C++ iterates bl->beginOp() while op->getAddr() == startoffset.
		ops := bb.opSlice()
		if len(ops) == 0 {
			continue
		}
		startAddr := ops[0].Addr()
		var phis []*PcodeOp
		for _, op := range ops {
			if op == nil || op.IsDead() {
				continue
			}
			if op.Addr() != startAddr {
				break
			}
			if op.Code() != CPUI_MULTIEQUAL {
				continue
			}
			phis = append(phis, op)
		}
		if len(phis) < 2 {
			continue
		}
		// For each pair, check whether all inputs match -- if so, later op
		// becomes a COPY of the earlier one's output.
		// C++ parity: previousOp() walk in ShadowVar::apply.
		for j := 1; j < len(phis); j++ {
			op := phis[j]
			for k := 0; k < j; k++ {
				prev := phis[k]
				if prev.NumInput() != op.NumInput() {
					continue
				}
				allSame := true
				for s := 0; s < op.NumInput(); s++ {
					if prev.Input(s) != op.Input(s) {
						allSame = false
						break
					}
				}
				if !allSame || prev.Output() == nil {
					continue
				}
				// Rewrite op as COPY(prev.Output).
				for s := op.NumInput() - 1; s >= 1; s-- {
					data.OpUnsetInput(op, s)
				}
				data.OpSetOpcode(op, CPUI_COPY)
				op.SetNumInputs(1)
				data.OpUnsetInput(op, 0)
				data.OpSetInput(op, prev.Output(), 0)
				a.count++
				break
			}
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionVarnodeProps -- REAL (subset)
// ---------------------------------------------------------------------------

// ActionVarnodeProps processes special Varnode properties: replace zero-value
// varnodes (nzmask & consume == 0) with constant zero.
// C++ parity: coreaction.hh ActionVarnodeProps; coreaction.cc ActionVarnodeProps::apply
type ActionVarnodeProps struct {
	ActionBase
}

var _ Action = (*ActionVarnodeProps)(nil)

// NewActionVarnodeProps constructs ActionVarnodeProps.
// C++ parity: coreaction.hh ActionVarnodeProps::ActionVarnodeProps
func NewActionVarnodeProps(group string) *ActionVarnodeProps {
	act := &ActionVarnodeProps{}
	act.ActionBase = NewActionBase(act, 0, "varnodeprops", group)
	return act
}

// Clone clones ActionVarnodeProps for the provided group list.
// C++ parity: coreaction.hh ActionVarnodeProps::clone
func (a *ActionVarnodeProps) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionVarnodeProps(a.GetGroup())
}

// totalReplaceConstant replaces every use of vn with a freshly materialised
// constant of the given value. It is the Go equivalent of the C++ helper
// Funcdata::totalReplaceConstant used by ActionVarnodeProps::apply.
// C++ parity: funcdata_varnode.cc Funcdata::totalReplaceConstant
func totalReplaceConstant(data *Funcdata, vn *Varnode, val uint64) {
	// A marker (MULTIEQUAL/INDIRECT) never takes a constant directly: its
	// readers share one COPY of the constant placed after vn's definition
	// (or at the start of the entry block for an input).
	var newrep *Varnode
	for _, op := range vn.DescendIter() {
		slot := op.GetSlot(vn)
		if slot < 0 {
			continue
		}
		rep := data.NewConstant(vn.Size(), val)
		if op.IsMarker() {
			if newrep == nil {
				var copyop *PcodeOp
				if vn.IsWritten() {
					copyop = data.NewOp(1, vn.Def().Addr())
					data.OpSetOpcode(copyop, CPUI_COPY)
					newrep = data.NewUniqueOut(vn.Size(), copyop)
					data.OpSetInput(copyop, rep, 0)
					data.OpInsertAfter(copyop, vn.Def())
				} else {
					bb := asBasic(data.GetBasicBlocks().GetBlock(0))
					copyop = data.NewOp(1, bb.startAddr())
					data.OpSetOpcode(copyop, CPUI_COPY)
					newrep = data.NewUniqueOut(vn.Size(), copyop)
					data.OpSetInput(copyop, rep, 0)
					data.OpInsertBegin(copyop, bb)
				}
			}
			rep = newrep
		}
		data.OpSetInput(op, rep, slot)
	}
}

// Apply replaces varnodes whose non-zero mask intersected with consumed bits is
// empty with a constant zero (excluding constants, annotations, and COPY 0).
// TODO known mismatch: the readonlypropagate, volatile-replace, and
// autoLiveHold branches from the C++ require Funcdata::fillinReadOnly,
// Funcdata::replaceVolatile, and VarnodeAutoLiveHold clearing which are not
// present in Gosleigh. Only the NZMask/consume zero branch is ported.
// C++ parity: coreaction.cc ActionVarnodeProps::apply
func (a *ActionVarnodeProps) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	// Snapshot the list so iteration is safe across totalReplaceConstant.
	vns := data.GetVarnodeBank().AllVarnodes()
	for _, vn := range vns {
		if vn == nil || vn.IsAnnotation() || vn.IsConstant() {
			continue
		}
		if vn.IsReadOnly() || vn.IsVolatile() { // Varnode::hasActionProperty
			// Gosleigh always runs with the readonly option on, as the golden
			// pipeline does. TODO known mismatch: Funcdata::replaceVolatile.
			if vn.IsReadOnly() && data.fillinReadOnly(vn) {
				a.count++
			}
			continue
		}
		if vn.Size() <= 0 || vn.Size() > 8 {
			continue
		}
		if vn.NZMask()&vn.Consumed() != 0 {
			continue
		}
		// Don't replace a COPY 0 -- let constant propagation handle it.
		if vn.IsWritten() {
			def := vn.Def()
			if def != nil && def.Code() == CPUI_COPY {
				in := def.Input(0)
				if in != nil && in.IsConstant() && in.Offset() == 0 {
					continue
				}
			}
		}
		if vn.HasNoDescend() {
			continue
		}
		totalReplaceConstant(data, vn, 0)
		a.count++
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionConditionalConst -- REAL (port of coreaction.cc lines 4080-4557)
// ---------------------------------------------------------------------------

// ActionConditionalConst propagates boolean values known along one edge of a
// CBRANCH into MULTIEQUAL phis reachable from that edge.
// C++ parity: coreaction.hh ActionConditionalConst; coreaction.cc
// ActionConditionalConst::apply and its helpers (pushConstant,
// propagateConstant, findConstCompare, placeMultipleConstants, collectReachable,
// flowTogether, placeCopy, handlePhiNodes, testAlternatePath).
type ActionConditionalConst struct {
	ActionBase
}

var _ Action = (*ActionConditionalConst)(nil)

// NewActionConditionalConst constructs ActionConditionalConst.
// C++ parity: coreaction.hh ActionConditionalConst::ActionConditionalConst
func NewActionConditionalConst(group string) *ActionConditionalConst {
	act := &ActionConditionalConst{}
	act.ActionBase = NewActionBase(act, 0, "conditionalconst", group)
	return act
}

// Clone clones ActionConditionalConst for the provided group list.
// C++ parity: coreaction.hh ActionConditionalConst::clone
func (a *ActionConditionalConst) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionConditionalConst(a.GetGroup())
}

// Apply walks each CBRANCH, building a worklist of constPoints, and delegates
// the heavy lifting to condConstContext.propagateConstant which performs the
// full reach / flowTogether / placeCopy analysis from condexe.go. Each hit
// advances a.count so the main loop will iterate.
// C++ parity: coreaction.cc ActionConditionalConst::apply (lines 4525-4557)
func (a *ActionConditionalConst) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	bg := data.GetBasicBlocks()
	if bg == nil {
		return 0
	}
	// Propagating into MULTIEQUALs waits until the stack has been heritaged.
	useMulti := true
	if st := data.stackSpace(); st != nil && data.numHeritagePasses(st) <= 0 {
		useMulti = false
	}
	ctx := &condConstContext{
		data:       data,
		useMulti:   useMulti,
		markedOps:  make(map[*PcodeOp]bool),
		markedVars: make(map[*Varnode]bool),
	}
	for i := 0; i < bg.GetSize(); i++ {
		fb := bg.GetBlock(i)
		if fb == nil {
			continue
		}
		bb, ok := fb.Concrete().(*BlockBasic)
		if !ok || bb == nil {
			continue
		}
		cBranch := bb.LastOp()
		if cBranch == nil || cBranch.IsDead() || cBranch.Code() != CPUI_CBRANCH {
			continue
		}
		if cBranch.NumInput() < 2 {
			continue
		}
		boolVn := cBranch.Input(1)
		if boolVn == nil {
			continue
		}
		if fb.SizeOut() < 2 {
			continue
		}
		var blockDom [2]bool
		blockDom[0] = restrictedByConditional(fb.OutEdge(0).Point, fb)
		blockDom[1] = restrictedByConditional(fb.OutEdge(1).Point, fb)
		flipEdge := cBranch.HasFlag(PcodeOpBooleanFlip)
		var points []constPoint
		if boolVn.LoneDescend() == nil {
			falseVal := uint64(0)
			trueVal := uint64(1)
			if flipEdge {
				falseVal, trueVal = 1, 0
			}
			points = append(points, constPoint{
				vn:         boolVn,
				value:      falseVal,
				constBlock: fb.FalseOut(),
				inSlot:     fb.OutRevIndex(0),
				blockIsDom: blockDom[0],
			})
			points = append(points, constPoint{
				vn:         boolVn,
				value:      trueVal,
				constBlock: fb.TrueOut(),
				inSlot:     fb.OutRevIndex(1),
				blockIsDom: blockDom[1],
			})
		}
		ctx.findConstCompare(&points, boolVn, fb, blockDom, flipEdge)
		if len(points) == 0 {
			continue
		}
		before := ctx.changed
		ctx.propagateConstant(points)
		delta := ctx.changed - before
		a.count += delta
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionConditionalExe -- REAL (driver for condexe.go ConditionalExecution)
// ---------------------------------------------------------------------------

// ActionConditionalExe trims control flow whose branches cancel dataflow.
// C++ parity: condexe.hh ActionConditionalExe; condexe.cc
// ActionConditionalExe::apply, which drives ConditionalExecution::trial and
// ConditionalExecution::execute over every BlockBasic until no more changes.
type ActionConditionalExe struct {
	ActionBase
}

var _ Action = (*ActionConditionalExe)(nil)

// NewActionConditionalExe constructs ActionConditionalExe.
// C++ parity: condexe.hh ActionConditionalExe::ActionConditionalExe
func NewActionConditionalExe(group string) *ActionConditionalExe {
	act := &ActionConditionalExe{}
	act.ActionBase = NewActionBase(act, 0, "conditionalexe", group)
	return act
}

// Clone clones ActionConditionalExe for the provided group list.
// C++ parity: condexe.hh ActionConditionalExe::clone
func (a *ActionConditionalExe) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionConditionalExe(a.GetGroup())
}

// Apply iterates all basic blocks looking for modifiable conditional-execute
// configurations, calling ConditionalExecution.Trial then .Execute on every
// hit until a pass makes no changes. Matches C++ coreaction.cc lines 4478-4503.
// The elimination logic may not work with unreachable blocks.
// C++ parity: condexe.cc ActionConditionalExe::apply
func (a *ActionConditionalExe) Apply(data *Funcdata) int {
	if data == nil || data.HasFlag(FuncBlocksUnreachable) {
		return 0
	}
	bg := data.GetBasicBlocks()
	if bg == nil {
		return 0
	}
	condexe := NewConditionalExecution(data)
	for {
		changed := false
		for i := 0; i < bg.GetSize(); i++ {
			fb := bg.GetBlock(i)
			if fb == nil {
				continue
			}
			bb, ok := fb.Concrete().(*BlockBasic)
			if !ok || bb == nil {
				continue
			}
			if condexe.Trial(bb) {
				condexe.Execute()
				a.count++
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionSwitchNorm -- TODO
// ---------------------------------------------------------------------------

// ActionSwitchNorm normalises jumptable switches (labels + fold-in guards).
// C++ parity: coreaction.hh ActionSwitchNorm; coreaction.cc
// ActionSwitchNorm::apply and jumptable.cc JumpTable::recoverLabels /
// foldInNormalization / foldInGuards.
type ActionSwitchNorm struct {
	ActionBase
}

var _ Action = (*ActionSwitchNorm)(nil)

// NewActionSwitchNorm constructs ActionSwitchNorm.
// C++ parity: coreaction.hh ActionSwitchNorm::ActionSwitchNorm
func NewActionSwitchNorm(group string) *ActionSwitchNorm {
	act := &ActionSwitchNorm{}
	act.ActionBase = NewActionBase(act, 0, "switchnorm", group)
	return act
}

// Clone clones ActionSwitchNorm for the provided group list.
// C++ parity: coreaction.hh ActionSwitchNorm::clone
func (a *ActionSwitchNorm) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionSwitchNorm(a.GetGroup())
}

// Apply iterates every recovered JumpTable and, for ones that have not yet
// been labelled, runs matchModel -> recoverLabels -> foldInNormalization.
// foldInGuards is always re-run to pick up newly collapsed guards.
// A folded guard changes the switch's block structure, so the structure is
// rebuilt from scratch. C++ parity: coreaction.cc ActionSwitchNorm::apply.
func (a *ActionSwitchNorm) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	for i := 0; i < data.NumJumpTables(); i++ {
		jt := data.GetJumpTable(i)
		if jt == nil {
			continue
		}
		if !jt.IsLabelled() {
			jt.MatchModel(data)
			jt.RecoverLabels(data)
			jt.FoldInNormalization(data)
			a.count++
		}
		if jt.FoldInGuards(data) {
			data.SetStructureGraph(NewBlockGraph()) // Make sure we redo structure
			a.count++
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionSegmentize -- TODO
// ---------------------------------------------------------------------------

// ActionSegmentize rewrites segmentop user-ops into the CPUI_SEGMENTOP form.
// C++ parity: coreaction.hh ActionSegmentize; coreaction.cc
// ActionSegmentize::apply drives Architecture::userops::getSegmentOp and
// SegmentOp::unify.
type ActionSegmentize struct {
	ActionBase
	localCount int
}

var _ Action = (*ActionSegmentize)(nil)

// NewActionSegmentize constructs ActionSegmentize.
// C++ parity: coreaction.hh ActionSegmentize::ActionSegmentize
func NewActionSegmentize(group string) *ActionSegmentize {
	act := &ActionSegmentize{}
	act.ActionBase = NewActionBase(act, 0, "segmentize", group)
	return act
}

// Reset resets per-function state.
// C++ parity: coreaction.hh ActionSegmentize::reset
func (a *ActionSegmentize) Reset(data *Funcdata) {
	a.localCount = 0
}

// Clone clones ActionSegmentize for the provided group list.
// C++ parity: coreaction.hh ActionSegmentize::clone
func (a *ActionSegmentize) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionSegmentize(a.GetGroup())
}

// Apply is a TODO stub: the SegmentOp user-op registry from
// Architecture::userops and SegmentOp::unify (userop.cc / globalcontext.cc)
// is not ported. On architectures without segmented memory (x86, ARM) the
// real action is also a no-op, so the stub is observationally correct today.
// C++ parity: coreaction.cc ActionSegmentize::apply
func (a *ActionSegmentize) Apply(data *Funcdata) int {
	_ = data
	// Mimic the once-per-function guard so future ports don't re-run.
	if a.localCount > 0 {
		return 0
	}
	a.localCount = 1
	return 0
}

// ---------------------------------------------------------------------------
// ActionRestrictLocal -- TODO
// ---------------------------------------------------------------------------

// ActionRestrictLocal marks stack slots that are used as function call
// parameters or saved-registers as "not mapped" in the local scope.
// C++ parity: coreaction.hh ActionRestrictLocal; coreaction.cc
// ActionRestrictLocal::apply relies on Funcdata::getCallSpecs and
// FuncCallSpecs::getSpacebaseOffset / ProtoParameter iteration, plus
// FuncProto::effectBegin/endIter for saved-register EffectRecord entries.
type ActionRestrictLocal struct {
	ActionBase
}

var _ Action = (*ActionRestrictLocal)(nil)

// NewActionRestrictLocal constructs ActionRestrictLocal.
// C++ parity: coreaction.hh ActionRestrictLocal::ActionRestrictLocal
func NewActionRestrictLocal(group string) *ActionRestrictLocal {
	act := &ActionRestrictLocal{}
	act.ActionBase = NewActionBase(act, 0, "restrictlocal", group)
	return act
}

// Clone clones ActionRestrictLocal for the provided group list.
// C++ parity: coreaction.hh ActionRestrictLocal::clone
func (a *ActionRestrictLocal) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionRestrictLocal(a.GetGroup())
}

// Apply walks each tracked call site and removes the stack slots used as
// parameter passing from the local scope, then walks FuncProto saved
// registers to flag their storage as unmapped. Both sub-passes short-circuit
// when the underlying metadata is missing.
// C++ parity: coreaction.cc ActionRestrictLocal::apply (lines 1958-2003)
// TODO known mismatch: the real iteration needs FuncCallSpecs::getSpacebaseOffset,
// FuncCallSpecs::getParam, FuncProto::effectBegin/effectEnd (EffectRecord),
// and ScopeLocal::markNotMapped / isUnaffectedStorage. None of those are
// ported yet, so the inner bodies degrade to no-ops and only the driver
// wiring runs -- when the helpers land this function will pick them up.
func (a *ActionRestrictLocal) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	sl := data.GetScopeLocal()
	if sl == nil {
		return 0
	}
	// Sub-pass 1: stack slots used by call parameters.
	// C++ parity: ActionRestrictLocal::apply (first for loop).
	for i := 0; i < data.NumCalls(); i++ {
		fc := data.GetCallSpecs(i)
		if fc == nil {
			continue
		}
		if !fc.IsInputLocked() {
			continue
		}
		so := fc.GetSpacebaseOffset()
		if so == spacebaseOffsetUnknown {
			continue
		}
		for j := 0; ; j++ {
			param, ok := fc.LockedParam(j)
			if !ok {
				break
			}
			spc := param.Addr.Space
			if spc == nil || spc.Kind != address.SpaceKindStack {
				continue
			}
			off := wrapSpaceOffset(spc, so+param.Addr.Offset)
			sl.MarkNotMapped(spc, off, param.Size, true)
		}
	}
	// Sub-pass 2: the stack slots where saved (unaffected, reload,
	// return-address) registers are spilled are not variables.
	// C++ parity: ActionRestrictLocal::apply (effect record loop) +
	// ScopeLocal::isUnaffectedStorage (the slot is in the scope's space).
	fp := data.GetFuncProto()
	if fp == nil || fp.Model() == nil {
		return 0
	}
	for _, eff := range fp.Model().Effects {
		if eff.Type == EffectKilledByCall {
			continue
		}
		vn := data.FindVarnodeInput(eff.Size, eff.Addr)
		if vn == nil || !vn.IsUnaffected() {
			continue
		}
		for _, op := range vn.DescendIter() {
			if op.Code() != CPUI_COPY {
				continue
			}
			out := op.Output()
			if out == nil || out.Space() != sl.SpaceID() {
				continue
			}
			sl.MarkNotMapped(out.Space(), out.Offset(), out.Size(), false)
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionUnjustifiedParams -- TODO
// ---------------------------------------------------------------------------

// ActionUnjustifiedParams grows input parameter varnodes that do not fit the
// prototype's justification container.
// C++ parity: coreaction.hh ActionUnjustifiedParams; coreaction.cc
// ActionUnjustifiedParams::apply calls FuncProto::unjustifiedInputParam and
// Funcdata::adjustInputVarnodes to widen the affected input range.
type ActionUnjustifiedParams struct {
	ActionBase
}

var _ Action = (*ActionUnjustifiedParams)(nil)

// NewActionUnjustifiedParams constructs ActionUnjustifiedParams.
// C++ parity: coreaction.hh ActionUnjustifiedParams::ActionUnjustifiedParams
func NewActionUnjustifiedParams(group string) *ActionUnjustifiedParams {
	act := &ActionUnjustifiedParams{}
	act.ActionBase = NewActionBase(act, 0, "unjustparams", group)
	return act
}

// Clone clones ActionUnjustifiedParams for the provided group list.
// C++ parity: coreaction.hh ActionUnjustifiedParams::clone
func (a *ActionUnjustifiedParams) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionUnjustifiedParams(a.GetGroup())
}

// Apply is a TODO stub: FuncProto::unjustifiedInputParam (fspec.cc) and
// Funcdata::adjustInputVarnodes (funcdata_varnode.cc) are not yet ported;
// without them there is no way to detect or widen mis-sized input slots.
// C++ parity: coreaction.cc ActionUnjustifiedParams::apply
func (a *ActionUnjustifiedParams) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	inputs := data.sortedInputVarnodes()
	for i := 0; i < len(inputs); i++ {
		vn := inputs[i]
		caddr, csize, ok := data.unjustifiedInputParam(vn.Addr(), vn.Size())
		if !ok {
			continue
		}
		for {
			// An earlier input overlapping the container widens it.
			overlaps := false
			for j := i; j >= 0; j-- {
				w := inputs[j]
				if w.Space() != caddr.Space {
					continue
				}
				last := w.Offset() + uint64(w.Size()) - 1
				if last >= caddr.Offset && w.Offset() < caddr.Offset {
					overlaps = true
					end := caddr.Offset + uint64(csize)
					caddr.Offset = w.Offset()
					csize = int32(end - caddr.Offset)
				}
			}
			if !overlaps {
				break
			}
			// The widened container may no longer be justified.
			na, ns, again := data.unjustifiedInputParam(caddr, csize)
			if !again {
				break
			}
			caddr, csize = na, ns
		}
		if !data.adjustInputVarnodes(caddr, csize) {
			continue
		}
		// Restart at the new input, as additions and deletions moved things.
		inputs = data.sortedInputVarnodes()
		i = len(inputs)
		for k, w := range inputs {
			if w.Space() == caddr.Space && w.Offset() >= caddr.Offset {
				i = k
				break
			}
		}
		i-- // the loop increment lands on the new input
		a.count++
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionHideShadow -- TODO
// ---------------------------------------------------------------------------

// ActionHideShadow hides shadow HighVariables created by speculative merges.
// C++ parity: coreaction.hh ActionHideShadow; coreaction.cc
// ActionHideShadow::apply calls Merge::hideShadows on every HighVariable.
type ActionHideShadow struct {
	ActionBase
}

var _ Action = (*ActionHideShadow)(nil)

// NewActionHideShadow constructs ActionHideShadow.
// C++ parity: coreaction.hh ActionHideShadow::ActionHideShadow
func NewActionHideShadow(group string) *ActionHideShadow {
	act := &ActionHideShadow{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "hideshadow", group)
	return act
}

// Clone clones ActionHideShadow for the provided group list.
// C++ parity: coreaction.hh ActionHideShadow::clone
func (a *ActionHideShadow) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionHideShadow(a.GetGroup())
}

// Apply walks every written Varnode, mark-guards each HighVariable to hit
// it exactly once, and calls Merge::hideShadows. Gosleigh lacks a persistent
// Funcdata.Merge accessor so we spin up a local Merge for the sweep; the
// mark bit on HighVariable is also absent, so we use a seen-set instead.
// C++ parity: coreaction.cc ActionHideShadow::apply (lines 4842-4860)
// TODO known mismatch: Merge::hideShadows is a stub (see merge.go) so the
// count never increments even when the driver fires correctly.
func (a *ActionHideShadow) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	merge := NewMerge(data)
	seen := make(map[*HighVariable]bool)
	for _, vn := range data.GetVarnodeBank().AllVarnodes() {
		if vn == nil || vn.IsFree() || !vn.IsWritten() {
			continue
		}
		high := vn.High()
		if high == nil || seen[high] {
			continue
		}
		seen[high] = true
		if merge.HideShadows(high) {
			a.count++
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionDynamicMapping -- TODO
// ---------------------------------------------------------------------------

// ActionDynamicMapping resolves dynamic Symbol entries by hashing live
// Varnodes against the function's DynamicHash table.
// C++ parity: coreaction.hh ActionDynamicMapping; coreaction.cc
// ActionDynamicMapping::apply walks ScopeLocal::beginDynamic/endDynamic and
// calls Funcdata::attemptDynamicMapping on each SymbolEntry.
type ActionDynamicMapping struct {
	ActionBase
}

var _ Action = (*ActionDynamicMapping)(nil)

// NewActionDynamicMapping constructs ActionDynamicMapping.
// C++ parity: coreaction.hh ActionDynamicMapping::ActionDynamicMapping
func NewActionDynamicMapping(group string) *ActionDynamicMapping {
	act := &ActionDynamicMapping{}
	act.ActionBase = NewActionBase(act, 0, "dynamicmapping", group)
	return act
}

// Clone clones ActionDynamicMapping for the provided group list.
// C++ parity: coreaction.hh ActionDynamicMapping::clone
func (a *ActionDynamicMapping) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDynamicMapping(a.GetGroup())
}

// Apply walks every dynamic SymbolEntry attached to the local scope and
// attempts to resolve it via DynamicHash.FindVarnode. On a successful
// resolution the Varnode is attached to the entry the same way
// attemptDynamicMapping does in C++.
// C++ parity: coreaction.cc ActionDynamicMapping::apply (lines 4863-4878)
// TODO known mismatch: Funcdata::attemptDynamicMapping (funcdata_varnode.cc)
// does more than AttachEntryToVarnode -- it also reconciles multi-equal
// replacements and the lateAttach list. DynamicHash.FindVarnode itself is
// a linear address-only scan (see dynamic.go) so multi-collision lookups
// return a coarser match than C++ uniqueHash.
func (a *ActionDynamicMapping) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	sl := data.GetScopeLocal()
	if sl == nil {
		return 0
	}
	var dhash DynamicHash
	for _, entry := range sl.DynamicEntries() {
		if entry == nil {
			continue
		}
		dhash.Clear()
		useAddr := entry.FirstUseAddress()
		vn := dhash.FindVarnode(data, useAddr, entry.Hash())
		if vn == nil {
			continue
		}
		sl.AttachEntryToVarnode(vn, entry)
		a.count++
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionDynamicSymbols -- TODO
// ---------------------------------------------------------------------------

// ActionDynamicSymbols makes the final attachment pass for dynamically-mapped
// symbols after type recovery has stabilised.
// C++ parity: coreaction.hh ActionDynamicSymbols; coreaction.cc
// ActionDynamicSymbols::apply calls Funcdata::attemptDynamicMappingLate on
// every dynamic SymbolEntry in ScopeLocal.
type ActionDynamicSymbols struct {
	ActionBase
}

var _ Action = (*ActionDynamicSymbols)(nil)

// NewActionDynamicSymbols constructs ActionDynamicSymbols.
// C++ parity: coreaction.hh ActionDynamicSymbols::ActionDynamicSymbols
func NewActionDynamicSymbols(group string) *ActionDynamicSymbols {
	act := &ActionDynamicSymbols{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "dynamicsymbols", group)
	return act
}

// Clone clones ActionDynamicSymbols for the provided group list.
// C++ parity: coreaction.hh ActionDynamicSymbols::clone
func (a *ActionDynamicSymbols) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionDynamicSymbols(a.GetGroup())
}

// Apply is the late-attachment companion to ActionDynamicMapping. It runs
// after type recovery has stabilised and re-hashes every dynamic entry,
// attaching it to whichever Varnode currently matches. Entries that resolve
// are counted; unresolved ones are left alone so later passes can retry.
// C++ parity: coreaction.cc ActionDynamicSymbols::apply (lines 4880-4895)
// TODO known mismatch: Funcdata::attemptDynamicMappingLate additionally
// walks the MULTIEQUAL fan-in and uses DynamicHash::uniqueHash with method
// bumping. The Go DynamicHash.UniqueHash is a stub that always calls
// CalcHash(method=0), so late mapping has looser collision resolution.
func (a *ActionDynamicSymbols) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	sl := data.GetScopeLocal()
	if sl == nil {
		return 0
	}
	var dhash DynamicHash
	for _, entry := range sl.DynamicEntries() {
		if entry == nil {
			continue
		}
		dhash.Clear()
		useAddr := entry.FirstUseAddress()
		vn := dhash.FindVarnode(data, useAddr, entry.Hash())
		if vn == nil {
			continue
		}
		// The late pass additionally forces a unique hash so the same
		// entry is reproducibly re-attached across restarts. UniqueHash
		// currently delegates to CalcHash(method=0) -- see dynamic.go.
		dhash.UniqueHash(vn, data)
		sl.AttachEntryToVarnode(vn, entry)
		a.count++
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionPrototypeWarnings -- PARTIAL
// ---------------------------------------------------------------------------

// ActionPrototypeWarnings emits user-facing warnings about prototypes that
// cannot be represented accurately.
// C++ parity: coreaction.hh ActionPrototypeWarnings; coreaction.cc
// ActionPrototypeWarnings::apply drives Funcdata::getOverride and iterates
// FuncCallSpecs for per-call warnings.
type ActionPrototypeWarnings struct {
	ActionBase
}

var _ Action = (*ActionPrototypeWarnings)(nil)

// NewActionPrototypeWarnings constructs ActionPrototypeWarnings.
// C++ parity: coreaction.hh ActionPrototypeWarnings::ActionPrototypeWarnings
func NewActionPrototypeWarnings(group string) *ActionPrototypeWarnings {
	act := &ActionPrototypeWarnings{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "prototypewarnings", group)
	return act
}

// Clone clones ActionPrototypeWarnings for the provided group list.
// C++ parity: coreaction.hh ActionPrototypeWarnings::clone
func (a *ActionPrototypeWarnings) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionPrototypeWarnings(a.GetGroup())
}

// Apply emits a single warning header when the Funcdata has no attached
// FuncProto. The C++ action produces several warnings derived from
// Override::generateOverrideMessages, FuncProto::hasInputErrors /
// hasOutputErrors / isModelUnknown, and per-call FuncCallSpecs errors; all
// of these fields are absent from Gosleigh's FuncProto and so their
// branches are skipped.
// TODO known mismatch: missing Override, FuncProto::hasInputErrors, and
// FuncCallSpecs::hasInputErrors / hasOutputErrors equivalents.
// C++ parity: coreaction.cc ActionPrototypeWarnings::apply
func (a *ActionPrototypeWarnings) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	// Override messages, in space order. C++ parity:
	// Override::generateOverrideMessages (generateDeadcodeDelayMessage).
	if len(data.deadcodeDelays) != 0 && data.heritage != nil {
		for _, sp := range data.heritage.spaces {
			if sp == nil {
				continue
			}
			if d, ok := data.deadcodeDelays[sp.Name]; ok && d >= 0 {
				data.warningHeader("Restarted to delay deadcode elimination for space: " + sp.Name)
			}
		}
	}
	if data.GetFuncProto() == nil {
		data.warningHeader("Prototype unavailable; parameter locations may be inaccurate")
	}
	return 0
}

// ---------------------------------------------------------------------------
// ActionInternalStorage -- TODO
// ---------------------------------------------------------------------------

// ActionInternalStorage marks STOREs to compiler-internal registers with the
// "unmapped" bit so they do not appear as addressable memory.
// C++ parity: coreaction.hh ActionInternalStorage; coreaction.cc
// ActionInternalStorage::apply walks FuncProto::internalBegin/internalEnd
// over VarnodeData entries and flags matching CPUI_STORE ops via
// setStoreUnmapped(). Relies on Varnode::isEventualConstant.
type ActionInternalStorage struct {
	ActionBase
}

var _ Action = (*ActionInternalStorage)(nil)

// NewActionInternalStorage constructs ActionInternalStorage.
// C++ parity: coreaction.hh ActionInternalStorage::ActionInternalStorage
func NewActionInternalStorage(group string) *ActionInternalStorage {
	act := &ActionInternalStorage{}
	act.ActionBase = NewActionBase(act, ActionRuleOncePerFunc, "internalstorage", group)
	return act
}

// Clone clones ActionInternalStorage for the provided group list.
// C++ parity: coreaction.hh ActionInternalStorage::clone
func (a *ActionInternalStorage) Clone(groups ActionGroupList) Action {
	if !a.MatchGroup(groups) {
		return nil
	}
	return NewActionInternalStorage(a.GetGroup())
}

// Apply walks the FuncProto internal-storage register list and marks every
// CPUI_STORE that targets one of those locations (and whose address operand
// is an eventual constant) with PcodeOpStoreUnmapped so the decompiler
// treats the write as scratch state instead of observable memory.
// C++ parity: coreaction.cc ActionInternalStorage::apply (lines 4949-4978)
// TODO known mismatch: FuncProto::internalBegin / internalEnd is not ported
// (funcproto.go exposes no internal-storage list yet), so the per-register
// loop is always empty. Varnode::isEventualConstant is also absent -- when
// both land, the body of the for-loop below becomes the real sweep.
func (a *ActionInternalStorage) Apply(data *Funcdata) int {
	if data == nil {
		return 0
	}
	fp := data.GetFuncProto()
	if fp == nil {
		return 0
	}
	// C++ parity: for each VarnodeData entry between internalBegin() and
	// internalEnd(), walk every Varnode at that (addr,size) and flag its
	// CPUI_STORE descendants whose address input is an eventual constant.
	// Kept as a driver skeleton until FuncProto grows internalBegin/End.
	internalStorage := internalStorageList(fp)
	for _, vd := range internalStorage {
		for _, vn := range data.GetVarnodeBank().AllVarnodes() {
			if vn == nil || vn.IsFree() {
				continue
			}
			if vn.Addr() != vd.addr || vn.Size() != vd.size {
				continue
			}
			for _, op := range vn.DescendIter() {
				if op == nil || op.Code() != CPUI_STORE {
					continue
				}
				// TODO known mismatch: Varnode::isEventualConstant(3,0)
				// is not ported (varnode_ssa.go); until then we only
				// flag the literal-constant case which is the narrow
				// subset the C++ check accepts.
				if op.NumInput() >= 2 && op.Input(1) != nil && op.Input(1).IsConstant() {
					op.SetAdditionalFlag(PcodeOpStoreUnmapped) // addlflags in C++ (shares a bit with IndirectSource)
					a.count++
				}
			}
		}
	}
	return 0
}

// internalStorageEntry mirrors the VarnodeData entries that C++ stores on
// FuncProto for internal-storage registers. The Go port has no such list
// yet; this helper exists so ActionInternalStorage has a stable iteration
// source once FuncProto.internalBegin/End lands.
// C++ parity: fspec.hh FuncProto::internalstorage
type internalStorageEntry struct {
	addr address.Address
	size int32
}

// internalStorageList returns the internal-storage register list for a
// FuncProto. Always empty today -- see the TODO in ActionInternalStorage.
// C++ parity: FuncProto::internalBegin / internalEnd
func internalStorageList(_ *FuncProto) []internalStorageEntry {
	return nil
}

// fillinReadOnly replaces every read of a read-only Varnode with its value
// from the load image. A write to read-only storage only gets a warning.
// C++ parity: Funcdata::fillinReadOnly.
func (fd *Funcdata) fillinReadOnly(vn *Varnode) bool {
	if vn.IsWritten() { // Can't replace an output with a constant
		defop := vn.Def()
		if defop.IsMarker() {
			defop.SetAdditionalFlag(PcodeOpWarning) // Not a true write, ignore it
		} else if defop.addlFlags&PcodeOpWarning == 0 { // No warning generated before
			defop.SetAdditionalFlag(PcodeOpWarning)
			if !vn.IsAddrForce() || !vn.HasNoDescend() {
				fd.warning(fmt.Sprintf("Read-only address (%s,0x%0*x) is written", vn.Space().Name,
					2*vn.Space().AddrSize, vn.Offset()), defop.Addr())
			}
		}
		return false // No change was made
	}
	if vn.Size() > 8 {
		return false // The constant would exceed the precision
	}
	rd := fd.ImageReader()
	var res uint64
	var err error
	if rd == nil {
		err = fmt.Errorf("no load image")
	} else {
		res, err = rd(vn.Addr(), int(vn.Size())) // Little-endian value
	}
	if err != nil { // The value is not available from the load image
		vn.ClearFlags(VarnodeReadOnly) // Treat it as writeable
		return true
	}
	if vn.Space().BigEndian {
		swapped := uint64(0)
		for i := int32(0); i < vn.Size(); i++ {
			swapped = swapped<<8 | (res>>(8*uint(i)))&0xff
		}
		res = swapped
	}
	var locktype Datatype
	if vn.IsTypeLock() {
		locktype = vn.Type()
	}
	changemade := false
	for _, op := range vn.DescendIter() {
		i := op.GetSlot(vn)
		if op.IsMarker() { // Careful putting constants in here
			if op.Code() != CPUI_INDIRECT || i != 0 {
				continue
			}
			if out := op.Output(); out.Addr() == vn.Addr() {
				continue // Ignore an indirect to itself
			}
			fd.OpRemoveInput(op, 1) // Change the indirect to a COPY
			fd.OpSetOpcode(op, CPUI_COPY)
		}
		cvn := fd.NewConstant(vn.Size(), res)
		if locktype != nil {
			cvn.UpdateTypeLock(locktype, true, true) // Pass on the locked data-type
		}
		fd.OpSetInput(op, cvn, i)
		changemade = true
	}
	return changemade
}
