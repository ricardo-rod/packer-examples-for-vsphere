package vsphere

import (
	"testing"

	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

func TestExtraConfigV2RejectsNilWrongTypeAndMalformedEntries(t *testing.T) {
	for _, entries := range [][]types.BaseOptionValue{
		{(*types.OptionValue)(nil)},
		{&types.OptionValue{Key: "", Value: "value"}},
		{&types.OptionValue{Key: "key", Value: 1}},
	} {
		if _, err := extraConfigEntriesV2(entries); err == nil {
			t.Fatal("malformed ExtraConfig accepted")
		}
	}
}

func TestLockVMV3AuthorityAndTargetRolesRequireExactTypeAndPower(t *testing.T) {
	base := mo.VirtualMachine{Config: &types.VirtualMachineConfigInfo{Uuid: "bios", InstanceUuid: "instance"}, Runtime: types.VirtualMachineRuntimeInfo{PowerState: types.VirtualMachinePowerStatePoweredOff}}
	if _, err := lockAuthorityIdentityV3("vm-1", base); err != nil {
		t.Fatal(err)
	}
	template := base
	template.Config = &types.VirtualMachineConfigInfo{Uuid: "bios", InstanceUuid: "instance", Template: true}
	if _, err := targetCandidateIdentityV3("vm-2", template); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		call func() error
	}{
		{"authority template", func() error { _, err := lockAuthorityIdentityV3("vm-1", template); return err }},
		{"authority powered on", func() error {
			value := base
			value.Runtime.PowerState = types.VirtualMachinePowerStatePoweredOn
			_, err := lockAuthorityIdentityV3("vm-1", value)
			return err
		}},
		{"target ordinary VM", func() error { _, err := targetCandidateIdentityV3("vm-2", base); return err }},
		{"target powered on", func() error {
			value := template
			value.Runtime.PowerState = types.VirtualMachinePowerStatePoweredOn
			_, err := targetCandidateIdentityV3("vm-2", value)
			return err
		}},
		{"authority missing config", func() error { _, err := lockAuthorityIdentityV3("vm-1", mo.VirtualMachine{}); return err }},
		{"target missing config", func() error { _, err := targetCandidateIdentityV3("vm-2", mo.VirtualMachine{}); return err }},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.call(); err == nil {
				t.Fatal("invalid VM role accepted")
			}
		})
	}
}

func TestExtraConfigV3RejectsNilWrongTypeAndMalformedEntries(t *testing.T) {
	for _, entries := range [][]types.BaseOptionValue{
		{(*types.OptionValue)(nil)},
		{&types.OptionValue{Key: "", Value: "value"}},
		{&types.OptionValue{Key: "key", Value: 1}},
	} {
		if _, err := extraConfigEntriesV3(entries); err == nil {
			t.Fatal("malformed lock VM ExtraConfig accepted")
		}
	}
}
