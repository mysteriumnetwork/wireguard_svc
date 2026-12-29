// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

//go:build amd64 || arm64

package splittunnel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The part of the Windows Filtering Platform used here. Layouts are those of
// 64-bit Windows; the names of fwptypes.h and fwpmtypes.h are in the comments.

var (
	fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procEngineOpen             = fwpuclnt.NewProc("FwpmEngineOpen0")
	procEngineClose            = fwpuclnt.NewProc("FwpmEngineClose0")
	procTransactionBegin       = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procTransactionCommit      = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procTransactionAbort       = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procSubLayerAdd            = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFilterAdd              = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFilterDelete           = fwpuclnt.NewProc("FwpmFilterDeleteById0")
	procConnectionPolicyAdd    = fwpuclnt.NewProc("FwpmConnectionPolicyAdd0")
	procConnectionPolicyDelete = fwpuclnt.NewProc("FwpmConnectionPolicyDeleteByKey0")
)

type (
	displayData struct { // FWPM_DISPLAY_DATA0
		name, description *uint16
	}
	byteBlob struct { // FWP_BYTE_BLOB
		size uint32
		data *byte
	}
	value struct { // FWP_VALUE0, FWP_CONDITION_VALUE0
		kind uint32
		_    uint32
		data uintptr // the value, or for larger ones its address
	}
	valueRange struct { // FWP_RANGE0
		low, high value
	}
	condition struct { // FWPM_FILTER_CONDITION0
		field windows.GUID
		match uint32
		_     uint32
		value value
	}
	session struct { // FWPM_SESSION0
		key        windows.GUID
		display    displayData
		flags      uint32
		txnWaitMs  uint32
		processID  uint32
		_          uint32
		sid        *windows.SID
		username   *uint16
		kernelMode int32
		_          uint32
	}
	subLayer struct { // FWPM_SUBLAYER0
		key          windows.GUID
		display      displayData
		flags        uint32
		_            uint32
		providerKey  *windows.GUID
		providerData byteBlob
		weight       uint16
		_            [6]byte
	}
	filter struct { // FWPM_FILTER0
		key            windows.GUID
		display        displayData
		flags          uint32
		_              uint32
		providerKey    *windows.GUID
		providerData   byteBlob
		layer          windows.GUID
		subLayer       windows.GUID
		weight         value
		conditionCount uint32
		_              uint32
		conditions     *condition
		action         uint32
		actionKey      windows.GUID
		_              uint32
		context        windows.GUID
		_              *windows.GUID
		id             uint64
		effective      value
	}
	policySetting struct { // FWPM_NETWORK_CONNECTION_POLICY_SETTING0
		kind  uint32
		_     uint32
		value value
	}
	policySettings struct { // FWPM_NETWORK_CONNECTION_POLICY_SETTINGS0
		count uint32
		_     uint32
		list  *policySetting
	}
	providerContext struct { // FWPM_PROVIDER_CONTEXT3
		key          windows.GUID
		display      displayData
		flags        uint32
		_            uint32
		providerKey  *windows.GUID
		providerData byteBlob
		kind         uint32
		_            uint32
		settings     *policySettings
		id           uint64
	}
)

const (
	kindUint8              = 1
	kindUint16             = 2
	kindUint32             = 3
	kindUint64             = 4
	kindByteArray16        = 11
	kindByteBlob           = 12
	kindSecurityDescriptor = 14
	kindRange              = 0x102

	matchEqual       = 0
	matchRange       = 5
	matchFlagsAllSet = 6
	matchNotEqual    = 10

	actionBlock  = 0x1001
	actionPermit = 0x1002

	sessionDynamic         = 1  // FWPM_SESSION_FLAG_DYNAMIC
	authnWinNT             = 10 // RPC_C_AUTHN_WINNT
	isLoopback             = 1  // FWP_CONDITION_FLAG_IS_LOOPBACK
	unicast                = 1  // NlatUnicast
	contextNetworkPolicy   = 13 // FWPM_NETWORK_CONNECTION_POLICY_CONTEXT
	settingNextHopIface    = 1  // FWP_NETWORK_CONNECTION_POLICY_NEXT_HOP_INTERFACE
	ipVersion4, ipVersion6 = 0, 1
)

var (
	fieldFlags       = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
	fieldProgram     = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}} // ALE_APP_ID
	fieldUser        = windows.GUID{Data1: 0xaf043a0a, Data2: 0xb34d, Data3: 0x4f86, Data4: [8]byte{0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66}} // ALE_USER_ID
	fieldLocalIface  = windows.GUID{Data1: 0x4cd62a49, Data2: 0x59c3, Data3: 0x4969, Data4: [8]byte{0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4}}
	fieldRemote      = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	fieldRemotePort  = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
	fieldDestination = windows.GUID{Data1: 0x1ec1b7c9, Data2: 0x4eea, Data3: 0x4f5e, Data4: [8]byte{0xb9, 0xef, 0x76, 0xbe, 0xaa, 0xaf, 0x17, 0xee}} // IP_DESTINATION_ADDRESS_TYPE

	layerConnect4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnect6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerAccept4  = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerAccept6  = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}
)

// memory keeps in place what a call into Windows reads by address.
type memory struct{ runtime.Pinner }

func address[T any](m *memory, v T) uintptr {
	p := &v
	m.Pin(p)
	return uintptr(unsafe.Pointer(p))
}

func (m *memory) blob(data []byte) value {
	return value{kind: kindByteBlob, data: address(m, byteBlob{uint32(len(data)), &data[0]})}
}

func (m *memory) ip(a netip.Addr) value {
	if a.Is4() {
		b := a.As4()
		return value{kind: kindUint32, data: uintptr(binary.BigEndian.Uint32(b[:]))}
	}
	return value{kind: kindByteArray16, data: address(m, a.As16())}
}

func (m *memory) between(field windows.GUID, low, high value) condition {
	return condition{field: field, match: matchRange, value: value{kind: kindRange, data: address(m, valueRange{low, high})}}
}

func (m *memory) isProgram(p program) condition {
	if p.last == nil {
		return condition{field: fieldProgram, match: matchEqual, value: m.blob(p.first)}
	}
	return m.between(fieldProgram, m.blob(p.first), m.blob(p.last))
}

func (m *memory) isRemote(s span) condition {
	return m.between(fieldRemote, m.ip(s.first), m.ip(s.last))
}

func (m *memory) isOn(iface uint64) condition {
	return condition{field: fieldLocalIface, match: matchEqual, value: value{kind: kindUint64, data: address(m, iface)}}
}

func (m *memory) isUser(sd *windows.SECURITY_DESCRIPTOR) condition {
	blob := byteBlob{sd.Length(), (*byte)(unsafe.Pointer(sd))}
	return condition{field: fieldUser, match: matchEqual, value: value{kind: kindSecurityDescriptor, data: address(m, blob)}}
}

func isPort(port uint16) condition {
	return condition{field: fieldRemotePort, match: matchEqual, value: value{kind: kindUint16, data: uintptr(port)}}
}

func not(c condition) condition {
	c.match = matchNotEqual
	return c
}

var isLocal = condition{field: fieldFlags, match: matchFlagsAllSet, value: value{kind: kindUint32, data: isLoopback}}

// engine is a session with the filter engine. Whatever is added through it is
// gone when it is closed or the process ends.
type engine struct {
	handle   uintptr
	subLayer windows.GUID
	display  displayData
}

func openEngine(name string) (*engine, error) {
	text, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	e := &engine{display: displayData{text, text}}
	s := session{display: e.display, flags: sessionDynamic, txnWaitMs: windows.INFINITE}
	if err := call(procEngineOpen, 0, authnWinNT, 0, uintptr(unsafe.Pointer(&s)), uintptr(unsafe.Pointer(&e.handle))); err != nil {
		return nil, err
	}
	if e.subLayer, err = windows.GenerateGUID(); err != nil {
		e.close()
		return nil, err
	}
	// The first sublayer to be asked. What it blocks stays blocked, what it
	// permits the others may still block.
	l := subLayer{key: e.subLayer, display: e.display, weight: 0xffff}
	if err := call(procSubLayerAdd, e.handle, uintptr(unsafe.Pointer(&l)), 0); err != nil {
		e.close()
		return nil, err
	}
	return e, nil
}

func (e *engine) close() {
	_ = call(procEngineClose, e.handle)
}

// change makes all that f does take effect at once, or nothing of it.
func (e *engine) change(f func() error) error {
	if err := call(procTransactionBegin, e.handle, 0); err != nil {
		return err
	}
	err := f()
	if err == nil {
		err = call(procTransactionCommit, e.handle)
	}
	if err != nil {
		_ = call(procTransactionAbort, e.handle)
	}
	return err
}

// addPolicy sends new connections that meet all conditions out through an
// interface, whatever the routing table prefers. Windows takes one condition
// per field.
func (e *engine) addPolicy(v6 bool, weight, iface uint64, conditions ...condition) (windows.GUID, error) {
	key, err := windows.GenerateGUID()
	if err != nil {
		return key, err
	}
	var m memory
	defer m.Unpin()
	setting := policySetting{kind: settingNextHopIface, value: value{kind: kindUint64, data: address(&m, iface)}}
	context := providerContext{
		key:      key,
		display:  e.display,
		kind:     contextNetworkPolicy,
		settings: &policySettings{count: 1, list: &setting},
	}
	version := ipVersion4
	if v6 {
		version = ipVersion6
	}
	return key, call(procConnectionPolicyAdd, e.handle, uintptr(unsafe.Pointer(&context)), uintptr(version), uintptr(weight),
		uintptr(len(conditions)), uintptr(unsafe.Pointer(&conditions[0])), 0)
}

func (e *engine) deletePolicy(key windows.GUID) error {
	return call(procConnectionPolicyDelete, e.handle, uintptr(unsafe.Pointer(&key)))
}

// addFilter permits or blocks what meets the conditions, of which several for
// the same field mean any of them.
func (e *engine) addFilter(layer windows.GUID, weight uint8, action uint32, conditions ...condition) (id uint64, err error) {
	f := filter{
		display:        e.display,
		layer:          layer,
		subLayer:       e.subLayer,
		weight:         value{kind: kindUint8, data: uintptr(weight)},
		conditionCount: uint32(len(conditions)),
		conditions:     &conditions[0],
		action:         action,
	}
	err = call(procFilterAdd, e.handle, uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id)))
	return id, err
}

func (e *engine) deleteFilter(id uint64) error {
	return call(procFilterDelete, e.handle, uintptr(id))
}

// call is for functions which return their error instead of setting it.
//
//go:uintptrescapes
func call(p *windows.LazyProc, args ...uintptr) error {
	if err := p.Find(); err != nil {
		return err
	}
	if code, _, _ := p.Call(args...); code != 0 {
		return fmt.Errorf("%s: %w (%#x)", p.Name, syscall.Errno(code), code)
	}
	return nil
}
