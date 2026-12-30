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

import "github.com/knewstimek/gosleigh/pkg/address"

// FuncCallSpecs holds per-call prototype state.
// C++ parity: fspec.hh FuncCallSpecs (partial)
type FuncCallSpecs struct {
	FuncProto
	// activeInputState: FuncCallSpecs::activeinput.
	activeInputState *ParamActive
	// inputConsume estimates per input slot how many low bytes the callee
	// uses (0 = all). C++ parity: FuncCallSpecs::inputConsume.
	inputConsume []int32
	// inputActive: parameter recovery is in progress; the trials outlive it.
	// C++ parity: FuncCallSpecs::isinputactive.
	inputActive bool
	op          *PcodeOp
	fd          *Funcdata

	// effectiveExtraPop is the working extrapop for this call site: the
	// prototype's when known, otherwise solved by ActionStackPtrFlow.
	// C++ parity: FuncCallSpecs::effective_extrapop.
	effectiveExtraPop int32
	// stackoffset is the caller's stack-pointer offset at this call, relative
	// to the incoming stack pointer (spacebaseOffsetUnknown until resolved).
	// C++ parity: FuncCallSpecs::stackoffset.
	stackoffset uint64
	// stackPlaceholderSlot is the CALL input slot holding the stack-pointer
	// placeholder LOAD, or -1. C++ parity: FuncCallSpecs::stackPlaceholderSlot.
	stackPlaceholderSlot int
	// name/entryAddress identify the callee of a direct call.
	// C++ parity: FuncCallSpecs::name / entryaddress.
	name         string
	entryAddress address.Address
	// hostProto is the callee's prototype as reported by the host, standing
	// in for the callee Funcdata C++ links via queryFunction.
	hostProto *HostFunction
	// calleeReads is the read-before-write hint for the callee (beyond
	// Ghidra, see HostCalleeReads); nil without one.
	calleeReads []HostStorage
	// calleeNotInputs are registers the callee provably does not take from
	// the caller (beyond Ghidra, see HostCalleeNotInputs).
	calleeNotInputs []HostStorage
	// returnHinted: the output lock came from the callee return hint
	// (applyCalleeReturnHint), not the host.
	returnHinted bool
	// lockedIn / lockedOut are the callee's locked prototype slots (host
	// prototype with typelocked parameters / return), resolved to storage.
	// C++ parity: the ProtoParameters of a locked FuncProto (ProtoStoreSymbol).
	lockedIn  []ProtoSlot
	lockedOut *ProtoSlot
	// stackOutputLock: the locked return is a stack slot; its Varnode is
	// created when the stack is heritaged (the call's stack offset is known).
	// C++ parity: FuncCallSpecs::isstackoutputlock.
	stackOutputLock bool
}

// HostScope is the analysis environment's symbol database, queried by the
// decompiler core for facts it cannot derive from the function body. A nil
// HostScope behaves like the standalone C++ core with no program loaded.
// C++ parity: the ScopeGhidra global scope (queryFunction, data symbols).
type HostScope interface {
	// QueryFunction describes the function starting at addr.
	QueryFunction(addr address.Address) (HostFunction, bool)
	// QueryExternalRef returns the name of the external function whose
	// reference (e.g. an import address table slot) lives at addr.
	// C++ parity: Scope::queryExternalRefFunction / ExternRefSymbol.
	QueryExternalRef(addr address.Address) (name string, ok bool)
}

// HostCalleeReads answers, for a function entry, the register storage the
// function reads before writing it, as an analysis outside the core found it
// (pkg/analysis; beyond Ghidra, set with Funcdata.SetCalleeReads). It is a
// hint, not a prototype: the core uses it only to keep an argument Ghidra's
// core left inactive -- the caller's input passed on unchanged
// (AncestorRealistic::execute) or a value also read after the call -- which
// Ghidra's Java side covers by committing the callee's prototype first
// (Decompiler Parameter ID). Like Extensions.NestedPieceTrials it only fills
// a slot Ghidra left empty.
type HostCalleeReads interface {
	CalleeReadsBeforeWrite(entry address.Address) []HostStorage
}

// HostCalleeReturn is an optional extension of a HostCalleeReads source
// (pkg/analysis; beyond Ghidra): the size of the float the function at entry
// returns in its float output slot (4 float, 8 double), or 0 when unknown.
// The core applies it only to a callee whose return the host does not lock,
// as Ghidra's Java side would after committing the callee's prototype.
type HostCalleeReturn interface {
	CalleeFloatReturn(entry address.Address) int32
}

// HostCalleeNotInputs is an optional extension of a HostCalleeReads source
// (pkg/analysis; beyond Ghidra): register storage the function at entry
// provably does not take from its caller (every path writes it before
// reading it or returns without reading it). The core drops an argument
// trial Ghidra accepted in such storage -- a register merely live at the call,
// such as RCX left holding a class pointer before "call f(xmm0)" -- as Ghidra's
// Java side would after committing the callee's prototype.
type HostCalleeNotInputs interface {
	CalleeNotInputs(entry address.Address) []HostStorage
}

// HostCalleePrototype is an optional extension of a HostCalleeReads source
// (pkg/analysis; beyond Ghidra): the complete input list of the function at
// entry, in storage order, when the source can infer all of it (every
// register slot decided, every stack parameter read). The core locks the
// callee's inputs to it when the host does not, as Ghidra's Java side commits
// a prototype found by Decompiler Parameter ID; false leaves Ghidra's own
// recovery.
type HostCalleePrototype interface {
	CalleeInputs(entry address.Address) ([]HostParam, bool)
}

// HostFunction is what the host reports about a function: its display name
// and the prototype facts the C++ core receives from FunctionPrototype
// (Java grabFromFunction): calling-convention name ("" or "unknown" when not
// known) and extrapop (purge + stackshift; ExtrapopUnknown when unknown).
type HostFunction struct {
	Name string
	// Namespace is the scope path of Name (Name is qualified by it).
	Namespace string
	Model     string
	ExtraPop  int32
	// NoReturn: the function never returns (FuncProto::isNoReturn).
	NoReturn bool
	// InputLocked: Params is the complete, typed parameter list.
	// OutputLocked: Output is the typed return (Output.Type void = void).
	// C++ parity: FuncProto::isInputLocked / isOutputLocked.
	InputLocked, OutputLocked bool
	// ModelLock: the prototype's model is fixed (modellock).
	ModelLock bool
	// Dotdotdot: the prototype takes variable arguments.
	Dotdotdot bool
	// Inline: the prototype is inlined (an inline attribute or a call-fixup
	// injection). C++ parity: FuncProto::isInline.
	Inline bool
	Params []HostParam
	Output *HostParam
	// UnlockedParams are the parameters of a prototype whose input is not
	// locked (their types are not binding, except a this pointer's).
	// C++ parity: the ProtoParameters of an unlocked FuncProto store.
	UnlockedParams []HostParam
}

// HostParam is one storage slot of a host prototype: a register or a stack
// offset relative to the callee's stack pointer at entry, named by space.
type HostParam struct {
	Space   string
	Offset  uint64
	Size    int32
	Type    Datatype
	Name    string
	ThisPtr bool
	// NameLock and Isolate are the symbol's namelock and merge="false"
	// attributes. C++ parity: Symbol::decode (ATTRIB_NAMELOCK, ATTRIB_MERGE).
	NameLock, Isolate bool
	// JoinPieces is the storage of a "join" Space, most significant first.
	// C++ parity: JoinSpace::decodeAttributes (piece1..pieceN).
	JoinPieces []HostStorage
}

// HostStorage is one piece of join storage.
type HostStorage struct {
	Space  string
	Offset uint64
	Size   int32
}

// C++ parity: FuncCallSpecs::FuncCallSpecs + FlowInfo::queryCall/setFuncdata:
// a direct CALL records its entry address and takes the callee's display name
// from the global scope.
func newFuncCallSpecs(fd *Funcdata, op *PcodeOp) *FuncCallSpecs {
	fc := &FuncCallSpecs{
		FuncProto:            *NewFuncProto(nil),
		op:                   op,
		fd:                   fd,
		effectiveExtraPop:    ExtrapopUnknown,
		stackoffset:          spacebaseOffsetUnknown,
		stackPlaceholderSlot: -1,
	}
	op.callSpec = fc
	defer func() {
		// A prototype forced on this call site by an earlier pass applies from
		// the start. C++ parity: Override::applyPrototype (FlowInfo::setupCallSpecs).
		if fd != nil {
			if hp := fd.protoOverrides[op.Addr().Offset]; hp != nil {
				fc.hostProto = hp
			}
		}
	}()
	if op.Code() == CPUI_CALL && op.NumInput() > 0 && op.Input(0) != nil {
		if in0 := op.Input(0); !in0.IsConstant() {
			fc.entryAddress = in0.Addr()
			if fd != nil && fd.calleeReads != nil {
				fc.calleeReads = fd.calleeReads.CalleeReadsBeforeWrite(fc.entryAddress)
				if ni, ok := fd.calleeReads.(HostCalleeNotInputs); ok {
					fc.calleeNotInputs = ni.CalleeNotInputs(fc.entryAddress)
				}
			}
			if fd != nil && fd.hostScope != nil {
				if hf, ok := fd.queryHostFunction(fc.entryAddress); ok {
					fc.name = hf.Name
					fc.hostProto = &hf
				} else if name, ok := fd.hostScope.QueryExternalRef(fc.entryAddress); ok {
					// A call deindirected through an external reference has the
					// reference slot as its entry, and a restart rebuilds the call
					// from that entry alone: name it from the reference again.
					// C++ parity: FlowInfo::queryCall -> queryFunction(ExternRefSymbol::getRefAddr).
					fc.name = name
				}

			}
		}
	}
	return fc
}

// GetName returns the callee's display name ("" when unknown).
// C++ parity: FuncCallSpecs::getName.
func (fc *FuncCallSpecs) GetName() string { return fc.name }

// LockedReturn reports the declared storage even if the caller discards the result.
func (fc *FuncCallSpecs) LockedReturn() (ProtoSlot, bool) {
	if o := fc.lockedOut; fc.IsOutputLocked() && o != nil && o.Addr.Space != nil && o.Size > 0 && o.Type != nil && o.Type.Metatype() != TYPE_VOID {
		return *o, true
	}
	return ProtoSlot{}, false
}

// GetEntryAddress returns the callee entry address of a direct call.
// C++ parity: FuncCallSpecs::getEntryAddress.
func (fc *FuncCallSpecs) GetEntryAddress() address.Address { return fc.entryAddress }

// GetOp returns the CALL/CALLIND op this spec describes.
// C++ parity: FuncCallSpecs::getOp.
func (fc *FuncCallSpecs) GetOp() *PcodeOp { return fc.op }

// SetEffectiveExtraPop sets the working extrapop of this call site.
// C++ parity: FuncCallSpecs::setEffectiveExtraPop.
func (fc *FuncCallSpecs) SetEffectiveExtraPop(ep int32) { fc.effectiveExtraPop = ep }

// GetEffectiveExtraPop returns the working extrapop of this call site.
// C++ parity: FuncCallSpecs::getEffectiveExtraPop.
func (fc *FuncCallSpecs) GetEffectiveExtraPop() int32 { return fc.effectiveExtraPop }

// GetFuncdata returns the associated callee Funcdata, if any.
// TODO known mismatch: Gosleigh does not yet track callee Funcdata objects for calls.
// C++ parity: FuncCallSpecs::getFuncdata
func (fc *FuncCallSpecs) GetFuncdata() *Funcdata {
	if fc == nil {
		return nil
	}
	_ = fc.fd
	return nil
}

// InsertPcode inserts any upon-return p-code for this call site.
// TODO known mismatch: upon-return injection from pcodeinjectlib is not yet ported.
// C++ parity: FuncCallSpecs::insertPcode
func (fc *FuncCallSpecs) InsertPcode(_ *Funcdata) {}

// getInputBytesConsumed is the number of low bytes of the input in slot the
// callee is estimated to use, or 0 when all are presumed used.
// C++ parity: FuncCallSpecs::getInputBytesConsumed.
func (fc *FuncCallSpecs) getInputBytesConsumed(slot int) int32 {
	if slot >= len(fc.inputConsume) {
		return 0
	}
	return fc.inputConsume[slot]
}

// setInputBytesConsumed records the estimate for slot; it only shrinks.
// C++ parity: FuncCallSpecs::setInputBytesConsumed.
func (fc *FuncCallSpecs) setInputBytesConsumed(slot int, val int32) bool {
	for len(fc.inputConsume) <= slot {
		fc.inputConsume = append(fc.inputConsume, 0)
	}
	if old := fc.inputConsume[slot]; old == 0 || val < old {
		fc.inputConsume[slot] = val
		return true
	}
	return false
}
