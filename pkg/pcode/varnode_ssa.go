package pcode

import (
	"fmt"

	"github.com/knewstimek/gosleigh/pkg/address"
)

// ---------------------------------------------------------------------------
// Varnode flags -- uint32 bitmask (explicit hex values, NOT iota)
// C++ parity: varnode.hh Varnode::varnode_flags
// ---------------------------------------------------------------------------

const (
	VarnodeMark             uint32 = 0x01
	VarnodeConstant         uint32 = 0x02
	VarnodeAnnotation       uint32 = 0x04
	VarnodeInput            uint32 = 0x08
	VarnodeWritten          uint32 = 0x10
	VarnodeInsert           uint32 = 0x20
	VarnodeImplied          uint32 = 0x40
	VarnodeExplicit         uint32 = 0x80
	VarnodeTypeLock         uint32 = 0x100
	VarnodeNameLock         uint32 = 0x200
	VarnodeNoLocalAlias     uint32 = 0x400
	VarnodeVolatile         uint32 = 0x800
	VarnodeExternRef        uint32 = 0x1000
	VarnodeReadOnly         uint32 = 0x2000
	VarnodePersist          uint32 = 0x4000
	VarnodeAddrTied         uint32 = 0x8000
	VarnodeUnaffected       uint32 = 0x10000
	VarnodeSpaceBase        uint32 = 0x20000
	VarnodeIndirectOnly     uint32 = 0x40000
	VarnodeDirectWrite      uint32 = 0x80000
	VarnodeAddrForce        uint32 = 0x100000
	VarnodeMapped           uint32 = 0x200000
	VarnodeIndirectCreation uint32 = 0x400000
	VarnodeReturnAddress    uint32 = 0x800000
	VarnodeCoverDirty       uint32 = 0x1000000
	VarnodePrecisLo         uint32 = 0x2000000
	VarnodePrecisHi         uint32 = 0x4000000
	VarnodeIndirectStorage  uint32 = 0x8000000
	VarnodeHiddenRetParm    uint32 = 0x10000000
	VarnodeIncidentalCopy   uint32 = 0x20000000
	VarnodeAutoLiveHold     uint32 = 0x40000000
	VarnodeProtoPartial     uint32 = 0x80000000
)

// ---------------------------------------------------------------------------
// Varnode additional flags -- uint16 bitmask
// C++ parity: varnode.hh Varnode::addl_flags
// ---------------------------------------------------------------------------

const (
	VarnodeActiveHeritage       uint16 = 0x01
	VarnodeWriteMask            uint16 = 0x02
	VarnodeVacConsume           uint16 = 0x04
	VarnodeLisConsume           uint16 = 0x08
	VarnodePtrCheck             uint16 = 0x10
	VarnodePtrFlow              uint16 = 0x20
	VarnodeUnsignedPrint        uint16 = 0x40
	VarnodeLongPrint            uint16 = 0x80
	VarnodeStackStore           uint16 = 0x100
	VarnodeLockedInput          uint16 = 0x200
	VarnodeSpacebasePlaceholder uint16 = 0x400
	VarnodeStopUpPropagation    uint16 = 0x800
	VarnodeHasImpliedField      uint16 = 0x1000
)

// ---------------------------------------------------------------------------
// Varnode -- SSA data node in the P-code IR graph
// C++ parity: varnode.hh Varnode
// ---------------------------------------------------------------------------

// Varnode is an SSA data node in the P-code IR graph.
// Distinct from VarnodeData which is just a raw storage triple.
// C++ parity: varnode.hh Varnode
type Varnode struct {
	flags         uint32 // VarnodeXxx flags
	addlFlags     uint16 // additional flags
	consumeSeen   bool
	consumeQueued bool
	size          int32           // size in bytes
	createIndex   uint32          // monotonic creation ID (unique within VarnodeBank)
	mergeGroup    int16           // forced-merge group number
	loc           address.Address // storage location

	// SSA links
	def     *PcodeOp   // defining operation (nil if input or free)
	descend []*PcodeOp // operations that read this varnode

	// Non-zero mask and consumed bits
	nzm      uint64 // bits known to possibly be non-zero
	consumed uint64 // bits consumed by descendants

	// High-level variable this varnode belongs to (set by ApplyCallingConvention).
	// C++ parity: Varnode::high
	high *HighVariable

	// tempType holds a provisional type assigned during ActionInferTypes propagation.
	// It is separate from the committed type (typ) so that
	// multi-pass propagation can accumulate candidates before committing.
	// Not part of the C++ Varnode struct; Go-local inference scratch field.
	tempType Datatype

	// symbolEntry is the SymbolEntry that maps this Varnode to a Symbol (or nil).
	// The owning HighVariable reads it back through HighVariable::getSymbol to
	// resolve the mapped Symbol for the merge guards.
	// C++ parity: Varnode::mapentry
	symbolEntry *SymbolEntry

	// typ is the committed data-type. C++ parity: Varnode::type
	typ Datatype
	// spaceConst is the address space a constant pointer operand encodes
	// (LOAD/STORE input 0). C++ parity: Varnode::getSpaceFromConst
	spaceConst *address.Space
	// spacebase is the space a spacebase register points into.
	spacebase *address.Space
	// indirectCause is the op an INDIRECT's iop operand refers to.
	// C++ parity: PcodeOp::getOpFromConst on the iop address
	indirectCause *PcodeOp
	// valueSet is the value set analysis node while a ValueSetSolver runs.
	// C++ parity: Varnode::temp.valueSet
	valueSet *valueSet
}

// NewVarnode creates a Varnode. Initializes flags based on space type.
// C++ parity: Varnode::Varnode(int4 s, const Address &m, Datatype *dt)
func NewVarnode(size int32, loc address.Address) *Varnode {
	vn := &Varnode{
		size:     size,
		loc:      loc,
		consumed: ^uint64(0), // all bits consumed initially
	}
	if loc.Space != nil {
		switch {
		case loc.Space.IsConstant():
			vn.flags = VarnodeConstant
			vn.nzm = loc.Offset
		case loc.Space.Kind == address.SpaceKindFspec || loc.Space.Kind == address.SpaceKindIop:
			vn.flags = VarnodeAnnotation | VarnodeCoverDirty
			vn.nzm = ^uint64(0)
		default:
			vn.flags = VarnodeCoverDirty
			vn.nzm = ^uint64(0)
		}
	}
	return vn
}

// ---------------------------------------------------------------------------
// Basic accessors
// ---------------------------------------------------------------------------

func (vn *Varnode) Addr() address.Address { return vn.loc }
func (vn *Varnode) Space() *address.Space { return vn.loc.Space }
func (vn *Varnode) Offset() uint64        { return vn.loc.Offset }
func (vn *Varnode) Size() int32           { return vn.size }
func (vn *Varnode) Def() *PcodeOp         { return vn.def }
func (vn *Varnode) SetDef(op *PcodeOp) {
	if vn.def != op {
		vn.def = op
		vn.high.MarkCoverDirty()
	}
}
func (vn *Varnode) CreateIndex() uint32   { return vn.createIndex }
func (vn *Varnode) MergeGroup() int16     { return vn.mergeGroup }
func (vn *Varnode) SetMergeGroup(g int16) { vn.mergeGroup = g }
func (vn *Varnode) NZMask() uint64        { return vn.nzm }

// IsZeroExtended reports whether the value fits in its baseSize least
// significant bytes (the rest is known zero). C++ parity: Varnode::isZeroExtended.
func (vn *Varnode) IsZeroExtended(baseSize int32) bool {
	if baseSize >= vn.size {
		return false
	}
	if vn.size > 8 {
		def := vn.Def()
		return def != nil && def.Code() == CPUI_INT_ZEXT && def.Input(0).Size() <= baseSize
	}
	return vn.nzm>>(8*uint(baseSize)) == 0
}
func (vn *Varnode) SetNZMask(m uint64)   { vn.nzm = m }
func (vn *Varnode) Consumed() uint64     { return vn.consumed }
func (vn *Varnode) SetConsumed(c uint64) { vn.consumed = c }
func (vn *Varnode) AddlFlags() uint16    { return vn.addlFlags }

// Additional flag operations
// C++ parity: varnode.hh Varnode addl_flags accessors

func (vn *Varnode) SetAddlFlags(fl uint16)      { vn.addlFlags |= fl }
func (vn *Varnode) ClearAddlFlags(fl uint16)    { vn.addlFlags &^= fl }
func (vn *Varnode) HasAddlFlags(fl uint16) bool { return vn.addlFlags&fl != 0 }
func (vn *Varnode) IsActiveHeritage() bool      { return vn.addlFlags&VarnodeActiveHeritage != 0 }
func (vn *Varnode) SetActiveHeritage()          { vn.addlFlags |= VarnodeActiveHeritage }
func (vn *Varnode) ClearActiveHeritage()        { vn.addlFlags &^= VarnodeActiveHeritage }

// High returns the high-level variable this varnode belongs to, or nil.
// C++ parity: Varnode::getHigh
func (vn *Varnode) High() *HighVariable { return vn.high }

func (vn *Varnode) invalidateTypeVote() {
	if vn.high != nil {
		vn.high.typeRep = nil
	}
}

// SetHigh sets the high-level variable link.
func (vn *Varnode) SetHigh(hv *HighVariable) {
	if vn.high != hv {
		vn.invalidateTypeVote()
		vn.high = hv
		vn.invalidateTypeVote()
	}
}

// GetSymbolEntry returns the SymbolEntry mapping this Varnode to a Symbol, or nil.
// C++ parity: Varnode::getSymbolEntry
func (vn *Varnode) GetSymbolEntry() *SymbolEntry {
	if vn == nil {
		return nil
	}
	return vn.symbolEntry
}

// copySymbol copies the data-type, symbol mapping and its locks from vn.
// C++ parity: Varnode::copySymbol.
func (v *Varnode) copySymbol(vn *Varnode) {
	if dt := vn.Type(); dt != nil {
		SetVarnodeType(v, dt)
	}
	v.symbolEntry = vn.symbolEntry
	v.ClearFlags(VarnodeTypeLock | VarnodeNameLock)
	v.SetFlags(vn.flags & (VarnodeTypeLock | VarnodeNameLock))
}

// copySymbolIfValid copies vn's equate markup onto this constant when the two
// constants are close in the sense of the equate.
// C++ parity: Varnode::copySymbolIfValid.
func (v *Varnode) copySymbolIfValid(vn *Varnode) {
	e := vn.GetSymbolEntry()
	if e == nil || e.Symbol() == nil || e.Symbol().Category() != SymbolEquate {
		return
	}
	if e.Symbol().isValueClose(v.Offset(), v.Size()) {
		v.copySymbol(vn) // Propagate the markup into our new constant
	}
}

// SetSymbolEntry attaches a Symbol mapping to this Varnode. The Varnode is
// marked mapped (and namelocked when the Symbol is namelocked); the data-type
// is not changed. The owning HighVariable resolves the Symbol lazily through
// GetSymbol, so no eager high update is needed here.
// C++ parity: Varnode::setSymbolEntry (varnode.cc:429)
func (vn *Varnode) SetSymbolEntry(entry *SymbolEntry) {
	if vn == nil {
		return
	}
	vn.symbolEntry = entry
	fl := VarnodeMapped
	if entry != nil {
		if sym := entry.Symbol(); sym != nil && sym.IsNameLocked() {
			fl |= VarnodeNameLock
		}
	}
	vn.SetFlags(fl)
}

// ---------------------------------------------------------------------------
// Flag operations
// ---------------------------------------------------------------------------

func (vn *Varnode) Flags() uint32 { return vn.flags }
func (vn *Varnode) SetFlags(fl uint32) {
	if fl&^vn.flags&(VarnodeWritten|VarnodeInput|VarnodeTypeLock) != 0 {
		vn.invalidateTypeVote()
	}
	vn.flags |= fl
}
func (vn *Varnode) ClearFlags(fl uint32) {
	if fl&vn.flags&(VarnodeWritten|VarnodeInput|VarnodeTypeLock) != 0 {
		vn.invalidateTypeVote()
	}
	vn.flags &^= fl
}
func (vn *Varnode) HasFlags(fl uint32) bool { return vn.flags&fl != 0 }

// ---------------------------------------------------------------------------
// Boolean queries
// ---------------------------------------------------------------------------

func (vn *Varnode) IsConstant() bool   { return vn.flags&VarnodeConstant != 0 }
func (vn *Varnode) IsAnnotation() bool { return vn.flags&VarnodeAnnotation != 0 }
func (vn *Varnode) IsInput() bool      { return vn.flags&VarnodeInput != 0 }
func (vn *Varnode) IsWritten() bool    { return vn.flags&VarnodeWritten != 0 }
func (vn *Varnode) IsFree() bool       { return vn.flags&(VarnodeWritten|VarnodeInput) == 0 }

// IsHeritageKnown reports whether the varnode's SSA location is already resolved,
// so an incremental heritage pass can skip it. C++ Varnode::isHeritageKnown tests
// the insert|constant|annotation flags. Gosleigh has no explicit insert flag, but
// after a heritage pass every renamed read is replaced by the reaching definition
// (a written varnode) or a function input, so a varnode counts as known once it is
// a constant, an annotation, a definition, or an input. Genuinely new free reads
// (neither written nor input) remain unresolved and fall through to processing.
// C++ parity: varnode.hh Varnode::isHeritageKnown.
func (vn *Varnode) IsHeritageKnown() bool {
	return vn.flags&(VarnodeConstant|VarnodeAnnotation|VarnodeWritten|VarnodeInput) != 0
}
func (vn *Varnode) IsImplied() bool  { return vn.flags&VarnodeImplied != 0 }
func (vn *Varnode) IsExplicit() bool { return vn.flags&VarnodeExplicit != 0 }
func (vn *Varnode) IsMark() bool     { return vn.flags&VarnodeMark != 0 }
func (vn *Varnode) SetMark()         { vn.flags |= VarnodeMark }
func (vn *Varnode) ClearMark()       { vn.flags &^= VarnodeMark }
func (vn *Varnode) IsAddrTied() bool {
	return vn.flags&(VarnodeAddrTied|VarnodeInsert) == (VarnodeAddrTied | VarnodeInsert)
}
func (vn *Varnode) IsAddrForce() bool { return vn.flags&VarnodeAddrForce != 0 }
func (vn *Varnode) IsPersist() bool   { return vn.flags&VarnodePersist != 0 }
func (vn *Varnode) IsReadOnly() bool  { return vn.flags&VarnodeReadOnly != 0 }
func (vn *Varnode) IsVolatile() bool  { return vn.flags&VarnodeVolatile != 0 }
func (vn *Varnode) IsSpaceBase() bool { return vn.flags&VarnodeSpaceBase != 0 }
func (vn *Varnode) IsTypeLock() bool  { return vn.flags&VarnodeTypeLock != 0 }

// CopyShadow reports whether vn and op2 hold the same value -- that is,
// both can be traced back to the same varnode through chains of COPY ops.
// C++ parity: Varnode::copyShadow (varnode.cc:977)
func (vn *Varnode) CopyShadow(op2 *Varnode) bool {
	if vn == op2 {
		return true
	}
	// Trace vn to its COPY-chain root; check op2 at each step.
	root := vn
	for root.IsWritten() && root.Def().Code() == CPUI_COPY {
		root = root.Def().Input(0)
		if root == op2 {
			return true
		}
	}
	// Trace op2 to its COPY-chain root; compare against vn's root.
	for op2.IsWritten() && op2.Def().Code() == CPUI_COPY {
		op2 = op2.Def().Input(0)
		if root == op2 {
			return true
		}
	}
	return false
}
func (vn *Varnode) IsNameLock() bool      { return vn.flags&VarnodeNameLock != 0 }
func (vn *Varnode) IsReturnAddress() bool { return vn.flags&VarnodeReturnAddress != 0 }

// HasNoLocalAlias reports that no pointer into the local frame can reach this
// storage. C++ parity: Varnode::hasNoLocalAlias.
func (vn *Varnode) HasNoLocalAlias() bool  { return vn.flags&VarnodeNoLocalAlias != 0 }
func (vn *Varnode) IsPrecisLo() bool       { return vn.flags&VarnodePrecisLo != 0 }
func (vn *Varnode) IsPrecisHi() bool       { return vn.flags&VarnodePrecisHi != 0 }
func (vn *Varnode) IsDirectWrite() bool    { return vn.flags&VarnodeDirectWrite != 0 }
func (vn *Varnode) IsIndirectOnly() bool   { return vn.flags&VarnodeIndirectOnly != 0 }
func (vn *Varnode) IsUnaffected() bool     { return vn.flags&VarnodeUnaffected != 0 }
func (vn *Varnode) IsIncidentalCopy() bool { return vn.flags&VarnodeIncidentalCopy != 0 }

// IsAutoLive: exempt from dead-code removal. C++ parity: Varnode::isAutoLive.
func (vn *Varnode) IsAutoLive() bool {
	return vn.flags&(VarnodeAddrForce|VarnodeAutoLiveHold) != 0
}
func (vn *Varnode) IsMapped() bool       { return vn.flags&VarnodeMapped != 0 }
func (vn *Varnode) IsProtoPartial() bool { return vn.flags&VarnodeProtoPartial != 0 }
func (vn *Varnode) HasNoDescend() bool   { return len(vn.descend) == 0 }

// C++ parity: varnode.hh Varnode::isIndirectZero
func (vn *Varnode) IsIndirectZero() bool {
	return vn != nil && vn.flags&(VarnodeConstant|VarnodeIndirectCreation) == (VarnodeConstant|VarnodeIndirectCreation)
}

func (vn *Varnode) SetImplied()    { vn.SetFlags(VarnodeImplied) }
func (vn *Varnode) ClearImplied()  { vn.ClearFlags(VarnodeImplied) }
func (vn *Varnode) SetExplicit()   { vn.SetFlags(VarnodeExplicit) }
func (vn *Varnode) ClearExplicit() { vn.ClearFlags(VarnodeExplicit) }

// C++ parity: Varnode::setPrecisLo / setPrecisHi in varnode.hh.
func (vn *Varnode) SetPrecisLo()   { vn.SetFlags(VarnodePrecisLo) }
func (vn *Varnode) ClearPrecisLo() { vn.ClearFlags(VarnodePrecisLo) }
func (vn *Varnode) SetPrecisHi()   { vn.SetFlags(VarnodePrecisHi) }
func (vn *Varnode) ClearPrecisHi() { vn.ClearFlags(VarnodePrecisHi) }

// ---------------------------------------------------------------------------
// Descendant management
// ---------------------------------------------------------------------------

// AddDescend adds a reading PcodeOp to this varnode's descendant list.
func (vn *Varnode) AddDescend(op *PcodeOp) {
	vn.descend = append(vn.descend, op)
	vn.markCoverDirty()
}

// markCoverDirty flags that the cover of this Varnode, and so of its high,
// must be rebuilt; cached intersection tests of the high are then retaken.
// C++ parity: Varnode::addDescend/eraseDescend setFlags(coverdirty) ->
// HighVariable::coverDirty.
func (vn *Varnode) markCoverDirty() {
	if vn.IsFree() {
		vn.invalidateTypeVote()
	}
	vn.flags |= VarnodeCoverDirty
	if vn.high != nil {
		vn.high.MarkCoverDirty()
	}
}

// EraseDescend removes one occurrence of op from the descendant list.
func (vn *Varnode) EraseDescend(op *PcodeOp) {
	for i, d := range vn.descend {
		if d == op {
			vn.descend = append(vn.descend[:i], vn.descend[i+1:]...)
			vn.markCoverDirty()
			return
		}
	}
}

// DestroyDescend clears the entire descendant list.
func (vn *Varnode) DestroyDescend() {
	vn.descend = vn.descend[:0]
	vn.markCoverDirty()
}

// LoneDescend returns the single reading op, or nil if zero or multiple readers.
func (vn *Varnode) LoneDescend() *PcodeOp {
	if len(vn.descend) == 1 {
		return vn.descend[0]
	}
	return nil
}

// NumDescend returns the number of reading operations.
func (vn *Varnode) NumDescend() int {
	return len(vn.descend)
}

// DescendIter returns a snapshot copy of the descendant list.
func (vn *Varnode) DescendIter() []*PcodeOp {
	out := make([]*PcodeOp, len(vn.descend))
	copy(out, vn.descend)
	return out
}

// ---------------------------------------------------------------------------
// Overlap / intersection / containment
// C++ parity: varnode.cc Varnode::intersects, Varnode::contains, Varnode::overlap
// ---------------------------------------------------------------------------

// CharacterizeOverlap returns the storage overlap relationship between vn and op2.
// Returns:
//
//	0 - no overlap (different spaces or non-overlapping byte ranges)
//	1 - partial overlap (byte ranges overlap but are not identical)
//	2 - identical storage (same space, same offset, same size)
//
// C++ parity: varnode.cc Varnode::characterizeOverlap (lines 155-170)
func (vn *Varnode) CharacterizeOverlap(op2 *Varnode) int {
	if vn.loc.Space != op2.loc.Space {
		return 0
	}
	if vn.loc.Offset == op2.loc.Offset {
		if vn.size == op2.size {
			return 2
		}
		return 1
	} else if vn.loc.Offset < op2.loc.Offset {
		thisRight := vn.loc.Offset + uint64(vn.size-1)
		if thisRight < op2.loc.Offset {
			return 0
		}
		return 1
	} else {
		opRight := op2.loc.Offset + uint64(op2.size-1)
		if opRight < vn.loc.Offset {
			return 0
		}
		return 1
	}
}

// Intersects returns true if the byte ranges of two varnodes overlap in the same space.
// Constant-space varnodes never intersect (matching C++ behavior).
func (vn *Varnode) Intersects(other *Varnode) bool {
	if vn.loc.Space != other.loc.Space {
		return false
	}
	if vn.loc.Space.IsConstant() {
		return false
	}
	a := vn.loc.Offset
	b := other.loc.Offset
	if b < a {
		return a < b+uint64(other.size)
	}
	return b < a+uint64(vn.size)
}

// IntersectsAddr returns true if this varnode's range overlaps [addr, addr+sz).
func (vn *Varnode) IntersectsAddr(addr address.Address, sz int32) bool {
	if vn.loc.Space != addr.Space {
		return false
	}
	if vn.loc.Space.IsConstant() {
		return false
	}
	a := vn.loc.Offset
	b := addr.Offset
	if b < a {
		return a < b+uint64(sz)
	}
	return b < a+uint64(vn.size)
}

// Contains returns a containment code:
//
//	-1: other starts before this
//	 0: other is fully contained (equal extent or within)
//	 1: other starts inside but extends past end
//	 2: other starts at or after end
//	 3: different or constant spaces (non-comparable)
//
// C++ parity: varnode.cc Varnode::contains
func (vn *Varnode) Contains(other *Varnode) int {
	if vn.loc.Space != other.loc.Space {
		return 3
	}
	if vn.loc.Space.IsConstant() {
		return 3
	}
	a := vn.loc.Offset
	b := other.loc.Offset
	if b < a {
		return -1
	}
	if b >= a+uint64(vn.size) {
		return 2
	}
	if b+uint64(other.size) > a+uint64(vn.size) {
		return 1
	}
	return 0
}

// Overlap returns the byte offset where the LSB of this varnode falls within other,
// or -1 if no overlap. Endian-aware.
// C++ parity: varnode.cc Varnode::overlap
func (vn *Varnode) Overlap(other *Varnode) int {
	if vn.loc.Space != other.loc.Space {
		return -1
	}
	if vn.loc.Space.IsConstant() {
		return -1
	}
	if !vn.loc.Space.BigEndian {
		// Little endian: check offset+0 within other
		return addrOverlap(vn.loc.Offset, other.loc.Offset, int32(other.size))
	}
	// Big endian: check offset+(size-1) within other
	over := addrOverlap(vn.loc.Offset+uint64(vn.size-1), other.loc.Offset, other.size)
	if over != -1 {
		return int(other.size) - 1 - over
	}
	return -1
}

// OverlapAddr returns the byte offset where the LSB of this varnode falls within
// [addr, addr+sz), or -1 if no overlap. Endian-aware.
// C++ parity: varnode.cc Varnode::overlap(const Address&, int4)
func (vn *Varnode) OverlapAddr(addr address.Address, sz int32) int {
	if vn.loc.Space != addr.Space {
		return -1
	}
	if vn.loc.Space.IsConstant() {
		return -1
	}
	if !vn.loc.Space.BigEndian {
		return addrOverlap(vn.loc.Offset, addr.Offset, sz)
	}
	over := addrOverlap(vn.loc.Offset+uint64(vn.size-1), addr.Offset, sz)
	if over != -1 {
		return int(sz) - 1 - over
	}
	return -1
}

// addrOverlap checks if (self) falls in [base, base+size).
// Returns the distance from base, or -1.
// C++ parity: Address::overlap(int4 skip, const Address &op, int4 size)
// with skip=0 (little-endian path) or skip=size-1 (big-endian path).
func addrOverlap(self, base uint64, size int32) int {
	dist := self - base // unsigned wraparound is intentional
	if dist >= uint64(size) {
		return -1
	}
	return int(dist)
}

// ---------------------------------------------------------------------------
// String representation (debug)
// ---------------------------------------------------------------------------

func (vn *Varnode) String() string {
	status := "free"
	if vn.IsInput() {
		status = "input"
	} else if vn.IsWritten() {
		status = "written"
	}
	spaceName := "<nil>"
	if vn.loc.Space != nil {
		spaceName = vn.loc.Space.Name
	}
	return fmt.Sprintf("Varnode(%s:0x%x[%d] %s #%d)",
		spaceName, vn.loc.Offset, vn.size, status, vn.createIndex)
}

// ---------------------------------------------------------------------------
// SeqNum comparison (needed by VarnodeBank sort)
// C++ parity: address.hh SeqNum::operator<
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// TempType -- inference scratch type (ActionInferTypes only)
// ---------------------------------------------------------------------------

// SetTempType sets the provisional type for this varnode during type inference.
// Does not affect the committed type returned by Type() / TypeReadFacing().
func (vn *Varnode) SetTempType(dt Datatype) {
	if vn == nil {
		return
	}
	vn.tempType = dt
}

// GetTempType returns the provisional type set during type inference, or nil.
func (vn *Varnode) GetTempType() Datatype {
	if vn == nil {
		return nil
	}
	return vn.tempType
}

// ClearTempType resets the provisional type to nil.
func (vn *Varnode) ClearTempType() {
	if vn == nil {
		return
	}
	vn.tempType = nil
}

// ---------------------------------------------------------------------------
// SeqNum comparison (needed by VarnodeBank sort)
// C++ parity: address.hh SeqNum::operator<
// ---------------------------------------------------------------------------

// SeqNumLess returns true if a < b in the natural SeqNum ordering.
// Compares address first, then the unique id (Time field).
// Address equality here is by space index and offset, matching
// Address.Less, so two Space objects for one space never make the order
// inconsistent (a binary search over it would otherwise stall).
func SeqNumLess(a, b SeqNum) bool {
	if a.Address.Less(b.Address) {
		return true
	}
	if b.Address.Less(a.Address) {
		return false
	}
	return a.Time < b.Time
}

// SeqNumEqual returns true if two SeqNums are identical.
func SeqNumEqual(a, b SeqNum) bool {
	if a.Time != b.Time {
		return false
	}
	return !a.Address.Less(b.Address) && !b.Address.Less(a.Address)
}
