package vsphere

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/evidence"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

func TestInstalledGovcEvidenceFieldAndLowerCamelJSON(t *testing.T) {
	govc, err := exec.LookPath("govc")
	if err != nil {
		t.Skip("govc is not installed")
	}
	ctx := context.Background()
	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	defer model.Remove()
	server := model.Service.NewServer()
	defer server.Close()
	client, err := govmomi.NewClient(ctx, server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Logout(ctx)
	finder := find.NewFinder(client.Client, true)
	dc, _ := finder.DefaultDatacenter(ctx)
	finder.SetDatacenter(dc)
	vm, err := finder.VirtualMachine(ctx, "DC0_H0_VM0")
	if err != nil {
		t.Fatal(err)
	}
	var state mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"runtime.powerState"}, &state); err != nil {
		t.Fatal(err)
	}
	if state.Runtime.PowerState == types.VirtualMachinePowerStatePoweredOn {
		task, _ := vm.PowerOff(ctx)
		if _, err := task.WaitForResult(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := vm.MarkAsTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	manager, _ := object.GetCustomFieldsManager(client.Client)
	if _, err := manager.Add(ctx, evidence.EvidenceFieldName, "VirtualMachine", nil, nil); err != nil {
		t.Fatal(err)
	}
	environment := append(os.Environ(), "GOVC_URL="+server.URL.String(), "GOVC_INSECURE=1", "GOVC_PERSIST_SESSION=false")
	run := func(arguments ...string) []byte {
		command := exec.CommandContext(ctx, govc, arguments...)
		command.Env = environment
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("govc %v: %v: %s", arguments, err, output)
		}
		return output
	}
	run("fields.set", evidence.EvidenceFieldName, "marker", vm.Reference().Value)
	var fields struct {
		Info []struct {
			Key   string `json:"key"`
			Value string `json:"value"`
		} `json:"info"`
	}
	if err := json.Unmarshal(run("fields.info", "-json", "-n", evidence.EvidenceFieldName, vm.Reference().Value), &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields.Info) != 1 || fields.Info[0].Key != evidence.EvidenceFieldName || fields.Info[0].Value != "marker" {
		t.Fatalf("fields JSON=%#v", fields)
	}
	var info map[string]any
	if err := json.Unmarshal(run("vm.info", "-json", vm.Reference().Value), &info); err != nil {
		t.Fatal(err)
	}
	if _, ok := info["virtualMachines"]; !ok {
		t.Fatalf("govc JSON keys=%v", info)
	}
	if _, legacy := info["VirtualMachines"]; legacy {
		t.Fatal("legacy capitalized govc JSON unexpectedly present")
	}
}
