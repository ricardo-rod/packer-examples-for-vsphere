package vsphere

import (
	"context"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/config"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/evidence"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/guestinfo"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

func TestVCSimExactCloneReconfigurePowerDestroy(t *testing.T) {
	if testing.Short() {
		t.Skip("vcsim integration")
	}
	ctx := context.Background()
	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	defer model.Remove()
	server := model.Service.NewServer()
	defer server.Close()
	bootstrap, err := govmomi.NewClient(ctx, server.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Logout(ctx)
	manager, err := object.GetCustomFieldsManager(bootstrap.Client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Add(ctx, evidence.EvidenceFieldName, "VirtualMachine", nil, nil); err != nil {
		t.Fatal(err)
	}
	finder := find.NewFinder(bootstrap.Client, true)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		t.Fatal(err)
	}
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
		task, err := vm.PowerOff(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := task.WaitForResult(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := vm.MarkAsTemplate(ctx); err != nil {
		t.Fatal(err)
	}
	folder, err := finder.DefaultFolder(ctx)
	if err != nil {
		t.Fatal(err)
	}
	folderName, _ := folder.ObjectName(ctx)
	datastore, err := finder.DefaultDatastore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	datastoreName, _ := datastore.ObjectName(ctx)
	pool, err := finder.ResourcePool(ctx, "DC0_C0/Resources")
	if err != nil {
		t.Fatal(err)
	}
	poolName, _ := pool.ObjectName(ctx)
	customPool, err := pool.Create(ctx, "validation", types.DefaultResourceConfigSpec())
	if err != nil {
		t.Fatal(err)
	}
	nestedPool, err := customPool.Create(ctx, "nested", types.DefaultResourceConfigSpec())
	if err != nil {
		t.Fatal(err)
	}
	network, err := finder.Network(ctx, "/DC0/network/VM Network")
	if err != nil {
		t.Fatal(err)
	}
	networkName := path.Base(network.GetInventoryPath())
	dcName, _ := dc.ObjectName(ctx)
	profile := config.Profile{Datacenter: dcName, Folder: folderName, Datastore: datastoreName, Cluster: "DC0_C0"}
	client, err := New(ctx, server.URL, true, profile)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	identity, err := client.ResolveCandidate(ctx, "DC0_H0_VM0")
	if err != nil {
		t.Fatal(err)
	}
	if identity.Moref != vm.Reference().Value {
		t.Fatalf("candidate moref = %q", identity.Moref)
	}
	targets, err := client.ResolveTargets(ctx, networkName)
	if err != nil {
		t.Fatal(err)
	}
	if targets.Network != network.Reference().Value {
		t.Fatalf("network moref = %q", targets.Network)
	}
	if targets.ResourcePool != pool.Reference().Value {
		t.Fatalf("root resource pool moref = %q, want %q", targets.ResourcePool, pool.Reference().Value)
	}
	client.profile.ResourcePool = "DC0_C0/" + poolName + "/validation/nested"
	targets, err = client.ResolveTargets(ctx, networkName)
	if err != nil {
		t.Fatal(err)
	}
	if targets.ResourcePool != nestedPool.Reference().Value {
		t.Fatalf("custom resource pool moref = %q, want %q", targets.ResourcePool, nestedPool.Reference().Value)
	}
	clone, err := client.ClonePoweredOff(ctx, identity.Moref, "validator-vcsim-clone", "")
	if err != nil {
		t.Fatal(err)
	}
	if clone.Identity.Moref == "" {
		t.Fatal("clone MoRef was not captured")
	}
	entries := []guestinfo.Entry{{Key: "guestinfo.metadata", Value: "dGVzdA=="}, {Key: "guestinfo.metadata.encoding", Value: "base64"}, {Key: "guestinfo.userdata", Value: "dGVzdA=="}, {Key: "guestinfo.userdata.encoding", Value: "base64"}}
	if err := client.Configure(ctx, clone.Identity.Moref, clone.MAC, entries, ""); err != nil {
		t.Fatal(err)
	}
	cloneVM, _ := client.vm(clone.Identity.Moref)
	var configured mo.VirtualMachine
	if err := cloneVM.Properties(ctx, cloneVM.Reference(), []string{"config.extraConfig"}, &configured); err != nil {
		t.Fatal(err)
	}
	if configured.Config == nil || len(configured.Config.ExtraConfig) < 2 {
		t.Fatal("ExtraConfig was not applied")
	}
	if err := client.PowerOn(ctx, clone.Identity.Moref); err != nil {
		t.Fatal(err)
	}
	if err := client.PowerOff(ctx, clone.Identity.Moref); err != nil {
		t.Fatal(err)
	}
	if err := client.Destroy(ctx, clone.Identity.Moref); err != nil {
		t.Fatal(err)
	}
	absent, err := client.Absent(ctx, clone.Identity.Moref)
	if err != nil {
		t.Fatal(err)
	}
	if !absent {
		t.Fatal("destroyed exact clone still exists")
	}
	started := time.Now().UTC()
	lease, err := vmlock.Prepare(ctx, client, identity.Moref, "integration-run", "validation", started)
	if err == nil {
		wal := vmlock.NewWAL("acquire", "0123456789abcdef0123456789abcdef", "integration-run", started.Format("20060102T150405Z"), started.Add(time.Minute).Format("20060102T150405Z"), lease)
		intent, publishErr := vmlock.PublishIntent(vmlock.FileWAL{Path: t.TempDir() + "/lock-wal.json"}, wal)
		if publishErr != nil {
			t.Fatal(publishErr)
		}
		outcome, commitErr := vmlock.Commit(ctx, client, lease, intent)
		lease, err = outcome.Lease, commitErr
	}
	if err != nil {
		if !strings.Contains(err.Error(), "NotSupported") {
			t.Fatal(err)
		}
		// govmomi v0.55.1 vcsim permits template annotation changes but rejects
		// ChangeVersion in every template reconfigure spec before applying it.
		task, reconfigureErr := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{Annotation: "vcsim-template-annotation"})
		if reconfigureErr != nil {
			t.Fatal(reconfigureErr)
		}
		if _, reconfigureErr = task.WaitForResult(ctx); reconfigureErr != nil {
			t.Fatal(reconfigureErr)
		}
		var annotated mo.VirtualMachine
		if err := vm.Properties(ctx, vm.Reference(), []string{"config.annotation"}, &annotated); err != nil || annotated.Config.Annotation != "vcsim-template-annotation" {
			t.Fatalf("template annotation was not applied: %v", err)
		}
	} else if _, err := vmlock.Release(ctx, client, identity.Moref, lease); err != nil {
		t.Fatal(err)
	}
	if err := client.WriteMarker(ctx, identity.Moref, evidence.EvidenceFieldName, "marker-value"); err != nil {
		t.Fatal(err)
	}
	marker, err := client.ReadMarker(ctx, identity.Moref, evidence.EvidenceFieldName)
	if err != nil || marker != "marker-value" {
		t.Fatalf("marker=%q err=%v", marker, err)
	}
}

func TestVCSimOrdinaryVMLockExtraConfigAddRemoveAdvancesVersion(t *testing.T) {
	if testing.Short() {
		t.Skip("vcsim integration")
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
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		t.Fatal(err)
	}
	finder.SetDatacenter(dc)
	vm, err := finder.VirtualMachine(ctx, "DC0_H0_VM0")
	if err != nil {
		t.Fatal(err)
	}
	setupTask, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{Annotation: "original simulator annotation"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setupTask.WaitForResult(ctx); err != nil {
		t.Fatal(err)
	}
	var before mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"config.annotation", "config.changeVersion", "config.extraConfig"}, &before); err != nil || before.Config == nil {
		t.Fatal(err)
	}
	originalAnnotation, originalVersion := before.Config.Annotation, before.Config.ChangeVersion
	key, value := vmlock.ReservedKeyV3, `{"probe":"v3"}`
	task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{ChangeVersion: originalVersion, ExtraConfig: []types.BaseOptionValue{&types.OptionValue{Key: key, Value: value}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.WaitForResult(ctx); err != nil {
		t.Fatal(err)
	}
	var acquired mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"config.annotation", "config.changeVersion", "config.extraConfig"}, &acquired); err != nil || acquired.Config == nil {
		t.Fatal(err)
	}
	if acquired.Config.ChangeVersion == "" || acquired.Config.ChangeVersion == originalVersion || acquired.Config.Annotation != originalAnnotation {
		t.Fatalf("before=%+v acquired=%+v", before.Config, acquired.Config)
	}
	count := 0
	for _, base := range acquired.Config.ExtraConfig {
		if option, ok := base.(*types.OptionValue); ok && option.Key == key && option.Value == value {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("reserved key count=%d", count)
	}
	acquiredVersion := acquired.Config.ChangeVersion
	task, err = vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{ChangeVersion: acquiredVersion, ExtraConfig: []types.BaseOptionValue{&types.OptionValue{Key: key, Value: ""}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := task.WaitForResult(ctx); err != nil {
		t.Fatal(err)
	}
	var restored mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"config.annotation", "config.changeVersion", "config.extraConfig"}, &restored); err != nil || restored.Config == nil {
		t.Fatal(err)
	}
	if restored.Config.ChangeVersion == acquiredVersion || restored.Config.Annotation != originalAnnotation {
		t.Fatalf("acquired=%+v restored=%+v", acquired.Config, restored.Config)
	}
	for _, base := range restored.Config.ExtraConfig {
		if option, ok := base.(*types.OptionValue); ok && option.Key == key {
			t.Fatal("reserved key was not removed")
		}
	}
	// vcsim proves ordinary-VM add/remove mechanics, but not the production
	// API's typed ConcurrentAccess behavior for two stale ChangeVersion writes.
}
