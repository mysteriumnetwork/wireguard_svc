// Copyright (c) 2026 BlockDev AG
//
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

//go:build amd64 || arm64

package splittunnel

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// As in fwptypes.h and fwpmtypes.h for 64 bit.
func TestLayouts(t *testing.T) {
	for name, is := range map[string][2]uintptr{
		"FWP_BYTE_BLOB":                                  {unsafe.Sizeof(byteBlob{}), 16},
		"FWP_VALUE0":                                     {unsafe.Sizeof(value{}), 16},
		"FWP_RANGE0":                                     {unsafe.Sizeof(valueRange{}), 32},
		"FWPM_FILTER_CONDITION0":                         {unsafe.Sizeof(condition{}), 40},
		"FWPM_FILTER_CONDITION0.conditionValue":          {unsafe.Offsetof(condition{}.value), 24},
		"FWPM_SESSION0":                                  {unsafe.Sizeof(session{}), 72},
		"FWPM_SESSION0.sid":                              {unsafe.Offsetof(session{}.sid), 48},
		"FWPM_SUBLAYER0":                                 {unsafe.Sizeof(subLayer{}), 72},
		"FWPM_SUBLAYER0.weight":                          {unsafe.Offsetof(subLayer{}.weight), 64},
		"FWPM_FILTER0":                                   {unsafe.Sizeof(filter{}), 200},
		"FWPM_FILTER0.layerKey":                          {unsafe.Offsetof(filter{}.layer), 64},
		"FWPM_FILTER0.weight":                            {unsafe.Offsetof(filter{}.weight), 96},
		"FWPM_FILTER0.filterCondition":                   {unsafe.Offsetof(filter{}.conditions), 120},
		"FWPM_FILTER0.action":                            {unsafe.Offsetof(filter{}.action), 128},
		"FWPM_FILTER0.providerContextKey":                {unsafe.Offsetof(filter{}.context), 152},
		"FWPM_FILTER0.filterId":                          {unsafe.Offsetof(filter{}.id), 176},
		"FWPM_FILTER0.effectiveWeight":                   {unsafe.Offsetof(filter{}.effective), 184},
		"FWPM_NETWORK_CONNECTION_POLICY_SETTING0":        {unsafe.Sizeof(policySetting{}), 24},
		"FWPM_NETWORK_CONNECTION_POLICY_SETTINGS0":       {unsafe.Sizeof(policySettings{}), 16},
		"FWPM_PROVIDER_CONTEXT3":                         {unsafe.Sizeof(providerContext{}), 88},
		"FWPM_PROVIDER_CONTEXT3.type":                    {unsafe.Offsetof(providerContext{}.kind), 64},
		"FWPM_PROVIDER_CONTEXT3.networkConnectionPolicy": {unsafe.Offsetof(providerContext{}.settings), 72},
	} {
		if is[0] != is[1] {
			t.Errorf("%s: %d, want %d", name, is[0], is[1])
		}
	}
}

func TestChangeIsAllOrNothing(t *testing.T) {
	e := testEngine(t)
	// An interface that does not exist: nobody is affected.
	add := func() (windows.GUID, error) {
		var m memory
		defer m.Unpin()
		return e.addPolicy(false, 1, nowhere, m.isProgram(program{first: encode(`\device\none`, 0, 0)}), m.isRemote(routable[0]))
	}
	var kept, dropped windows.GUID
	if err := e.change(func() (err error) { kept, err = add(); return err }); err != nil {
		t.Fatal(err)
	}
	broken := errors.New("broken")
	if err := e.change(func() (err error) {
		if err := e.deletePolicy(kept); err != nil {
			return err
		}
		if dropped, err = add(); err != nil {
			return err
		}
		return broken
	}); err != broken {
		t.Fatalf("got %v", err)
	}
	if err := e.deletePolicy(dropped); err == nil {
		t.Error("a policy of a change that failed is there")
	}
	if err := e.deletePolicy(kept); err != nil {
		t.Errorf("a policy is gone by a change that failed: %v", err)
	}
}

func TestStartRefuses(t *testing.T) {
	if !Supported() {
		t.Skip("this Windows is too old")
	}
	for name, config := range map[string]Config{
		"no mode":                      {Programs: []string{`C:\a.exe`}},
		"nothing to include":           {Mode: Include},
		"what it cannot find anywhere": {Mode: Include, Programs: []string{`C:\a.exe`, `a.exe`}},
	} {
		if s, err := Start(config); err == nil {
			s.Close()
			t.Errorf("%s: started", name)
		}
	}
}
