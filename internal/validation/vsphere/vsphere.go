package vsphere

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/config"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/evidence"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/guestinfo"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/fault"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

type Clone struct {
	Identity       evidence.Identity
	MAC            string
	TaskMoref      string
	CandidateMoref string
	FolderMoref    string
	Name           string
	OutcomeUnknown bool
}

type Provider interface {
	vmlock.LockVMBackendV3
	ResolveCandidate(context.Context, string) (evidence.Identity, error)
	ResolveLockAuthority(context.Context, string) (vmlock.Identity, error)
	EnsureNameAvailable(context.Context, string) error
	ResolveTargets(context.Context, string) (evidence.Targets, error)
	ClonePoweredOff(context.Context, string, string, string) (Clone, error)
	Configure(context.Context, string, string, []guestinfo.Entry, string) error
	PowerOn(context.Context, string) error
	WaitIPv4(context.Context, string, string) (string, error)
	PowerOff(context.Context, string) error
	Destroy(context.Context, string) error
	Absent(context.Context, string) (bool, error)
	WriteMarker(context.Context, string, string, string) error
	ReadMarker(context.Context, string, string) (string, error)
	Close(context.Context) error
}

func (c *Client) WriteMarker(ctx context.Context, moref, key, value string) error {
	if key != evidence.MarkerKey || len(value) > 2048 || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("provider marker is invalid")
	}
	vm, err := c.vm(moref)
	if err != nil {
		return err
	}
	return c.fields.Set(ctx, vm.Reference(), c.evidenceKey, value)
}

func (c *Client) ReadMarker(ctx context.Context, moref, key string) (string, error) {
	if key != evidence.MarkerKey {
		return "", fmt.Errorf("provider marker key is invalid")
	}
	return c.readField(ctx, moref, c.evidenceKey)
}

type Client struct {
	client      *govmomi.Client
	finder      *find.Finder
	profile     config.Profile
	targets     resolvedTargets
	fields      *object.CustomFieldsManager
	evidenceKey int32
	annotation  *AnnotationBackend
}

type resolvedTargets struct {
	dc        *object.Datacenter
	folder    *object.Folder
	datastore *object.Datastore
	pool      *object.ResourcePool
	network   object.NetworkReference
}

func New(ctx context.Context, endpoint *url.URL, insecure bool, profile config.Profile) (*Client, error) {
	client, err := govmomi.NewClient(ctx, endpoint, insecure)
	if err != nil {
		return nil, fmt.Errorf("vSphere connection failed: %w", err)
	}
	finder := find.NewFinder(client.Client, true)
	dcs, err := finder.DatacenterList(ctx, profile.Datacenter)
	if err != nil || len(dcs) != 1 {
		client.Logout(ctx)
		return nil, fmt.Errorf("datacenter identity is not exact")
	}
	finder.SetDatacenter(dcs[0])
	manager, err := object.GetCustomFieldsManager(client.Client)
	if err != nil {
		client.Logout(ctx)
		return nil, fmt.Errorf("custom fields manager unavailable")
	}
	definitions, err := manager.Field(ctx)
	if err != nil {
		client.Logout(ctx)
		return nil, fmt.Errorf("custom field preflight failed")
	}
	keys := map[string]int32{}
	for _, definition := range definitions {
		if definition.Name == evidence.EvidenceFieldName {
			if definition.ManagedObjectType != "VirtualMachine" {
				client.Logout(ctx)
				return nil, fmt.Errorf("custom field type mismatch")
			}
			if _, ok := keys[definition.Name]; ok {
				client.Logout(ctx)
				return nil, fmt.Errorf("custom field ambiguous")
			}
			keys[definition.Name] = definition.Key
		}
	}
	if len(keys) != 1 {
		client.Logout(ctx)
		return nil, fmt.Errorf("required VirtualMachine custom fields missing")
	}
	return &Client{client: client, finder: finder, profile: profile, targets: resolvedTargets{dc: dcs[0]}, fields: manager, evidenceKey: keys[evidence.EvidenceFieldName], annotation: NewAnnotationBackend(client.Client)}, nil
}

func (c *Client) readField(ctx context.Context, moref string, key int32) (string, error) {
	vm, err := c.vm(moref)
	if err != nil {
		return "", err
	}
	var entity mo.ManagedEntity
	if err := vm.Properties(ctx, vm.Reference(), []string{"customValue"}, &entity); err != nil {
		return "", err
	}
	value := ""
	count := 0
	for _, item := range entity.CustomValue {
		base := item.GetCustomFieldValue()
		if base.Key == key {
			typed, ok := item.(*types.CustomFieldStringValue)
			if !ok {
				return "", fmt.Errorf("custom field value type invalid")
			}
			value = typed.Value
			count++
		}
	}
	if count > 1 {
		return "", fmt.Errorf("custom field ambiguous")
	}
	return value, nil
}
func (c *Client) ReadLockState(ctx context.Context, moref string) (vmlock.State, error) {
	return c.annotation.ReadLockState(ctx, moref)
}

func (c *Client) ReadLockAuthorityV3(ctx context.Context, moref string) (vmlock.LockVMStateV3, error) {
	return c.annotation.ReadLockAuthorityV3(ctx, moref)
}

func (c *Client) ReadTargetCandidateV3(ctx context.Context, moref string) (vmlock.Identity, error) {
	return c.annotation.ReadTargetCandidateV3(ctx, moref)
}

func (c *Client) CASLockExtraConfigV3(ctx context.Context, moref, changeVersion, value string) error {
	return c.annotation.CASLockExtraConfigV3(ctx, moref, changeVersion, value)
}

func (c *Client) CASAnnotation(ctx context.Context, moref, changeVersion, annotation string) error {
	return c.annotation.CASAnnotation(ctx, moref, changeVersion, annotation)
}

func (c *Client) ReadConfigStateV2(ctx context.Context, moref string) (vmlock.ConfigStateV2, error) {
	return c.annotation.ReadConfigStateV2(ctx, moref)
}

func (c *Client) CASConfigV2(ctx context.Context, moref, changeVersion, annotation, value string) error {
	return c.annotation.CASConfigV2(ctx, moref, changeVersion, annotation, value)
}

func (c *Client) RestoreConfigV2(ctx context.Context, moref, changeVersion, annotation string) error {
	return c.annotation.RestoreConfigV2(ctx, moref, changeVersion, annotation)
}

type AnnotationBackend struct{ client *vim25.Client }

func NewAnnotationBackend(client *vim25.Client) *AnnotationBackend {
	return &AnnotationBackend{client: client}
}

func (b *AnnotationBackend) ReadLockState(ctx context.Context, moref string) (vmlock.State, error) {
	if !strings.HasPrefix(moref, "vm-") {
		return vmlock.State{}, fmt.Errorf("invalid VM reference")
	}
	ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: moref}
	vm := object.NewVirtualMachine(b.client, ref)
	var properties mo.VirtualMachine
	if err := vm.Properties(ctx, ref, []string{"name", "config.uuid", "config.instanceUuid", "config.changeVersion", "config.annotation", "config.template", "runtime.powerState"}, &properties); err != nil {
		return vmlock.State{}, err
	}
	if properties.Config == nil || !properties.Config.Template || properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOff {
		return vmlock.State{}, fmt.Errorf("lock target must be a powered-off template")
	}
	return vmlock.State{Moref: moref, Name: properties.Name, BIOSUUID: properties.Config.Uuid, InstanceUUID: properties.Config.InstanceUuid, Annotation: properties.Config.Annotation, ChangeVersion: properties.Config.ChangeVersion}, nil
}

func (b *AnnotationBackend) CASAnnotation(ctx context.Context, moref, changeVersion, annotation string) error {
	if !strings.HasPrefix(moref, "vm-") || changeVersion == "" {
		return fmt.Errorf("annotation CAS identity is invalid")
	}
	vm := object.NewVirtualMachine(b.client, types.ManagedObjectReference{Type: "VirtualMachine", Value: moref})
	task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{ChangeVersion: changeVersion, Annotation: annotation})
	if err == nil {
		_, err = task.WaitForResult(ctx)
	}
	if fault.Is(err, &types.ConcurrentAccess{}) {
		return vmlock.ErrContended
	}
	return err
}

func (b *AnnotationBackend) ReadConfigStateV2(ctx context.Context, moref string) (vmlock.ConfigStateV2, error) {
	if !strings.HasPrefix(moref, "vm-") {
		return vmlock.ConfigStateV2{}, fmt.Errorf("invalid VM reference")
	}
	ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: moref}
	vm := object.NewVirtualMachine(b.client, ref)
	var properties mo.VirtualMachine
	paths := []string{"name", "config.uuid", "config.instanceUuid", "config.changeVersion", "config.annotation", "config.extraConfig", "config.template", "runtime.powerState"}
	if err := vm.Properties(ctx, ref, paths, &properties); err != nil {
		return vmlock.ConfigStateV2{}, err
	}
	if properties.Config == nil || !properties.Config.Template || properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOff {
		return vmlock.ConfigStateV2{}, fmt.Errorf("config lock target must be a powered-off template")
	}
	entries, err := extraConfigEntriesV2(properties.Config.ExtraConfig)
	if err != nil {
		return vmlock.ConfigStateV2{}, err
	}
	identity := vmlock.Identity{Moref: moref, Name: properties.Name, BIOSUUID: properties.Config.Uuid, InstanceUUID: properties.Config.InstanceUuid}
	return vmlock.ConfigStateV2{Identity: identity, Annotation: properties.Config.Annotation, ChangeVersion: properties.Config.ChangeVersion, ExtraConfig: entries}, nil
}

func extraConfigEntriesV2(values []types.BaseOptionValue) ([]vmlock.ExtraConfigEntryV2, error) {
	entries := make([]vmlock.ExtraConfigEntryV2, 0, len(values))
	for _, base := range values {
		option, ok := base.(*types.OptionValue)
		if !ok || option == nil || option.Key == "" {
			return nil, fmt.Errorf("candidate ExtraConfig is malformed")
		}
		value, ok := option.Value.(string)
		if !ok {
			return nil, fmt.Errorf("candidate ExtraConfig value type is invalid")
		}
		entries = append(entries, vmlock.ExtraConfigEntryV2{Key: option.Key, Value: value})
	}
	return entries, nil
}

func (b *AnnotationBackend) CASConfigV2(ctx context.Context, moref, changeVersion, annotation, value string) error {
	if !strings.HasPrefix(moref, "vm-") || changeVersion == "" || value == "" {
		return fmt.Errorf("config CAS identity is invalid")
	}
	return b.reconfigureConfigV2(ctx, moref, types.VirtualMachineConfigSpec{ChangeVersion: changeVersion, Annotation: annotation, ExtraConfig: []types.BaseOptionValue{&types.OptionValue{Key: vmlock.ReservedKeyV2, Value: value}}})
}

func (b *AnnotationBackend) RestoreConfigV2(ctx context.Context, moref, changeVersion, annotation string) error {
	if !strings.HasPrefix(moref, "vm-") || changeVersion == "" {
		return fmt.Errorf("config restoration identity is invalid")
	}
	return b.reconfigureConfigV2(ctx, moref, types.VirtualMachineConfigSpec{ChangeVersion: changeVersion, Annotation: annotation, ExtraConfig: []types.BaseOptionValue{&types.OptionValue{Key: vmlock.ReservedKeyV2, Value: ""}}})
}

func (b *AnnotationBackend) reconfigureConfigV2(ctx context.Context, moref string, spec types.VirtualMachineConfigSpec) error {
	vm := object.NewVirtualMachine(b.client, types.ManagedObjectReference{Type: "VirtualMachine", Value: moref})
	task, err := vm.Reconfigure(ctx, spec)
	if err == nil && task == nil {
		err = fmt.Errorf("config reconfigure returned no task")
	}
	if err == nil {
		_, err = task.WaitForResult(ctx)
	}
	if fault.Is(err, &types.ConcurrentAccess{}) {
		return vmlock.ErrConfigContended
	}
	return err
}

func (b *AnnotationBackend) ReadLockAuthorityV3(ctx context.Context, moref string) (vmlock.LockVMStateV3, error) {
	if !strings.HasPrefix(moref, "vm-") {
		return vmlock.LockVMStateV3{}, fmt.Errorf("invalid VM reference")
	}
	ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: moref}
	vm := object.NewVirtualMachine(b.client, ref)
	var properties mo.VirtualMachine
	paths := []string{"name", "config.uuid", "config.instanceUuid", "config.changeVersion", "config.extraConfig", "config.template", "runtime.powerState"}
	if err := vm.Properties(ctx, ref, paths, &properties); err != nil {
		return vmlock.LockVMStateV3{}, err
	}
	authority, err := lockAuthorityIdentityV3(moref, properties)
	if err != nil {
		return vmlock.LockVMStateV3{}, err
	}
	entries, err := extraConfigEntriesV3(properties.Config.ExtraConfig)
	if err != nil {
		return vmlock.LockVMStateV3{}, err
	}
	return vmlock.LockVMStateV3{Authority: authority, ChangeVersion: properties.Config.ChangeVersion, ExtraConfig: entries}, nil
}

func (b *AnnotationBackend) ReadTargetCandidateV3(ctx context.Context, moref string) (vmlock.Identity, error) {
	if !strings.HasPrefix(moref, "vm-") {
		return vmlock.Identity{}, fmt.Errorf("invalid VM reference")
	}
	ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: moref}
	vm := object.NewVirtualMachine(b.client, ref)
	var properties mo.VirtualMachine
	if err := vm.Properties(ctx, ref, []string{"name", "config.uuid", "config.instanceUuid", "config.template", "runtime.powerState"}, &properties); err != nil {
		return vmlock.Identity{}, err
	}
	return targetCandidateIdentityV3(moref, properties)
}

func lockAuthorityIdentityV3(moref string, properties mo.VirtualMachine) (vmlock.Identity, error) {
	if properties.Config == nil || properties.Config.Template || properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOff {
		return vmlock.Identity{}, fmt.Errorf("lock authority must be a powered-off non-template VirtualMachine")
	}
	return vmlock.Identity{Moref: moref, Name: properties.Name, BIOSUUID: properties.Config.Uuid, InstanceUUID: properties.Config.InstanceUuid}, nil
}

func targetCandidateIdentityV3(moref string, properties mo.VirtualMachine) (vmlock.Identity, error) {
	if properties.Config == nil || !properties.Config.Template || properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOff {
		return vmlock.Identity{}, fmt.Errorf("target candidate must be a powered-off template VirtualMachine")
	}
	return vmlock.Identity{Moref: moref, Name: properties.Name, BIOSUUID: properties.Config.Uuid, InstanceUUID: properties.Config.InstanceUuid}, nil
}

func extraConfigEntriesV3(values []types.BaseOptionValue) ([]vmlock.ExtraConfigEntryV3, error) {
	entries := make([]vmlock.ExtraConfigEntryV3, 0, len(values))
	for _, base := range values {
		option, ok := base.(*types.OptionValue)
		if !ok || option == nil || option.Key == "" {
			return nil, fmt.Errorf("lock VM ExtraConfig is malformed")
		}
		value, ok := option.Value.(string)
		if !ok {
			return nil, fmt.Errorf("lock VM ExtraConfig value type is invalid")
		}
		entries = append(entries, vmlock.ExtraConfigEntryV3{Key: option.Key, Value: value})
	}
	return entries, nil
}

func (b *AnnotationBackend) CASLockExtraConfigV3(ctx context.Context, moref, changeVersion, value string) error {
	if !strings.HasPrefix(moref, "vm-") || changeVersion == "" {
		return fmt.Errorf("lock VM CAS identity is invalid")
	}
	if _, err := b.ReadLockAuthorityV3(ctx, moref); err != nil {
		return err
	}
	spec := types.VirtualMachineConfigSpec{ChangeVersion: changeVersion, ExtraConfig: []types.BaseOptionValue{&types.OptionValue{Key: vmlock.ReservedKeyV3, Value: value}}}
	vm := object.NewVirtualMachine(b.client, types.ManagedObjectReference{Type: "VirtualMachine", Value: moref})
	task, err := vm.Reconfigure(ctx, spec)
	if err == nil && task == nil {
		err = fmt.Errorf("lock VM reconfigure returned no task")
	}
	if err == nil {
		_, err = task.WaitForResult(ctx)
	}
	if fault.Is(err, &types.ConcurrentAccess{}) {
		return vmlock.ErrLockVMContendedV3
	}
	return err
}

func (c *Client) Close(ctx context.Context) error { return c.client.Logout(ctx) }

func (c *Client) ResolveCandidate(ctx context.Context, name string) (evidence.Identity, error) {
	vms, err := c.finder.VirtualMachineList(ctx, name)
	if err != nil {
		return evidence.Identity{}, fmt.Errorf("candidate lookup failed: %w", err)
	}
	var exact []*object.VirtualMachine
	for _, vm := range vms {
		objectName, nameErr := vm.ObjectName(ctx)
		if nameErr == nil && objectName == name {
			exact = append(exact, vm)
		}
	}
	if len(exact) != 1 {
		return evidence.Identity{}, fmt.Errorf("candidate identity is absent or ambiguous")
	}
	var properties mo.VirtualMachine
	if err := exact[0].Properties(ctx, exact[0].Reference(), []string{"name", "config.uuid", "config.instanceUuid", "config.changeVersion", "config.template", "runtime.powerState"}, &properties); err != nil {
		return evidence.Identity{}, fmt.Errorf("candidate inspection failed: %w", err)
	}
	if properties.Config == nil || !properties.Config.Template || properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOff {
		return evidence.Identity{}, fmt.Errorf("candidate must be a powered-off template")
	}
	return identity(exact[0], properties), nil
}

func (c *Client) ResolveLockAuthority(ctx context.Context, inventoryPath string) (vmlock.Identity, error) {
	vm, err := c.finder.VirtualMachine(ctx, inventoryPath)
	if err != nil {
		return vmlock.Identity{}, fmt.Errorf("lock authority lookup failed: %w", err)
	}
	state, err := c.annotation.ReadLockAuthorityV3(ctx, vm.Reference().Value)
	if err != nil {
		return vmlock.Identity{}, fmt.Errorf("lock authority inspection failed: %w", err)
	}
	if state.Authority.Name != path.Base(inventoryPath) {
		return vmlock.Identity{}, fmt.Errorf("lock authority inventory identity mismatch")
	}
	return state.Authority, nil
}

func (c *Client) EnsureNameAvailable(ctx context.Context, name string) error {
	vms, err := c.finder.VirtualMachineList(ctx, name)
	if err != nil && !strings.Contains(err.Error(), "not found") {
		return fmt.Errorf("clone preexistence check failed: %w", err)
	}
	for _, vm := range vms {
		objectName, nameErr := vm.ObjectName(ctx)
		if nameErr != nil {
			return nameErr
		}
		if objectName == name {
			return fmt.Errorf("validation clone name already exists")
		}
	}
	return nil
}

func identity(vm *object.VirtualMachine, properties mo.VirtualMachine) evidence.Identity {
	result := evidence.Identity{Moref: vm.Reference().Value, Name: properties.Name}
	if properties.Config != nil {
		result.BIOSUUID = properties.Config.Uuid
		result.InstanceUUID = properties.Config.InstanceUuid
		result.ChangeVersion = properties.Config.ChangeVersion
	}
	return result
}

func exactNamed[T interface {
	ObjectName(context.Context) (string, error)
}](ctx context.Context, items []T, name string) (T, error) {
	var zero T
	var exact []T
	expectedName := path.Base(name)
	for _, item := range items {
		value, err := item.ObjectName(ctx)
		if err == nil && value == expectedName {
			exact = append(exact, item)
		}
	}
	if len(exact) != 1 {
		return zero, fmt.Errorf("inventory target is absent or ambiguous")
	}
	return exact[0], nil
}

func (c *Client) ResolveTargets(ctx context.Context, networkName string) (evidence.Targets, error) {
	resourcePoolSelector, err := c.profile.EffectiveResourcePool()
	if err != nil {
		return evidence.Targets{}, err
	}
	folders, err := c.finder.FolderList(ctx, c.profile.Folder)
	if err != nil {
		return evidence.Targets{}, err
	}
	folder, err := exactNamed(ctx, folders, c.profile.Folder)
	if err != nil {
		return evidence.Targets{}, err
	}
	datastores, err := c.finder.DatastoreList(ctx, c.profile.Datastore)
	if err != nil {
		return evidence.Targets{}, err
	}
	datastore, err := exactNamed(ctx, datastores, c.profile.Datastore)
	if err != nil {
		return evidence.Targets{}, err
	}
	pools, err := c.finder.ResourcePoolList(ctx, resourcePoolSelector)
	if err != nil {
		return evidence.Targets{}, err
	}
	pool, err := exactNamed(ctx, pools, resourcePoolSelector)
	if err != nil {
		return evidence.Targets{}, err
	}
	networks, err := c.finder.NetworkList(ctx, networkName)
	if err != nil {
		return evidence.Targets{}, err
	}
	network, err := exactNetwork(ctx, networks, networkName)
	if err != nil {
		return evidence.Targets{}, err
	}
	c.targets.folder, c.targets.datastore, c.targets.pool, c.targets.network = folder, datastore, pool, network
	return evidence.Targets{Datacenter: c.targets.dc.Reference().Value, Folder: folder.Reference().Value, Datastore: datastore.Reference().Value, ResourcePool: pool.Reference().Value, Network: network.Reference().Value}, nil
}

func exactNetwork(_ context.Context, items []object.NetworkReference, name string) (object.NetworkReference, error) {
	var exact []object.NetworkReference
	for _, item := range items {
		if path.Base(item.GetInventoryPath()) == name {
			exact = append(exact, item)
		}
	}
	if len(exact) != 1 {
		return nil, fmt.Errorf("network identity is absent or ambiguous")
	}
	return exact[0], nil
}

func (c *Client) vm(moref string) (*object.VirtualMachine, error) {
	if !strings.HasPrefix(moref, "vm-") {
		return nil, fmt.Errorf("invalid VM reference")
	}
	return object.NewVirtualMachine(c.client.Client, types.ManagedObjectReference{Type: "VirtualMachine", Value: moref}), nil
}

func (c *Client) ClonePoweredOff(ctx context.Context, candidateMoref, cloneName, nicLabel string) (Clone, error) {
	if c.targets.folder == nil || c.targets.datastore == nil || c.targets.pool == nil {
		return Clone{}, fmt.Errorf("targets were not resolved")
	}
	candidate, err := c.vm(candidateMoref)
	if err != nil {
		return Clone{}, err
	}
	datastore := c.targets.datastore.Reference()
	pool := c.targets.pool.Reference()
	spec := types.VirtualMachineCloneSpec{PowerOn: false, Template: false, Location: types.VirtualMachineRelocateSpec{Datastore: &datastore, Pool: &pool}}
	task, err := candidate.Clone(ctx, c.targets.folder, cloneName, spec)
	if err != nil {
		return Clone{}, fmt.Errorf("clone failed: %w", err)
	}
	partial := Clone{TaskMoref: task.Reference().Value, CandidateMoref: candidateMoref, FolderMoref: c.targets.folder.Reference().Value, Name: cloneName}
	result, err := task.WaitForResult(ctx)
	interrupted := false
	if err != nil {
		interrupted = true
		recovered, unknown := recoverCloneTask(func(recovery context.Context) (*types.TaskInfo, error) { return task.WaitForResult(recovery) }, task.Cancel)
		if unknown {
			partial.OutcomeUnknown = true
			return partial, fmt.Errorf("clone task outcome is unknown after cancellation")
		}
		result = recovered
	}
	reference, ok := result.Result.(types.ManagedObjectReference)
	if !ok || reference.Type != "VirtualMachine" {
		return partial, fmt.Errorf("clone task returned no exact VM reference")
	}
	clone := object.NewVirtualMachine(c.client.Client, reference)
	var properties mo.VirtualMachine
	partial.Identity = evidence.Identity{Moref: reference.Value, Name: cloneName}
	if err := clone.Properties(ctx, reference, []string{"name", "config.uuid", "config.instanceUuid", "config.changeVersion", "config.template", "runtime.powerState"}, &properties); err != nil {
		return partial, err
	}
	partial.Identity = identity(clone, properties)
	if properties.Name != cloneName || properties.Config == nil || properties.Config.Template || properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOff {
		return partial, fmt.Errorf("clone identity or power state is invalid")
	}
	devices, err := clone.Device(ctx)
	if err != nil {
		return partial, err
	}
	cards := devices.SelectByType((*types.VirtualEthernetCard)(nil))
	var selected types.BaseVirtualDevice
	if nicLabel != "" {
		selected = devices.Find(nicLabel)
		if selected == nil {
			return partial, fmt.Errorf("requested NIC label was not found")
		}
		if _, ok := selected.(types.BaseVirtualEthernetCard); !ok {
			return partial, fmt.Errorf("requested device is not an ethernet card")
		}
	} else {
		if len(cards) != 1 {
			return partial, fmt.Errorf("clone has ambiguous virtual ethernet devices; use --nic-label")
		}
		selected = cards[0]
	}
	mac := selected.(types.BaseVirtualEthernetCard).GetVirtualEthernetCard().MacAddress
	partial.MAC = mac
	if interrupted {
		return partial, fmt.Errorf("clone completed after primary context cancellation")
	}
	return partial, nil
}

func recoverCloneTask(wait func(context.Context) (*types.TaskInfo, error), cancel func(context.Context) error) (*types.TaskInfo, bool) {
	ctx, done := context.WithTimeout(context.Background(), 30*time.Second)
	defer done()
	_ = cancel(ctx)
	info, err := wait(ctx)
	return info, err != nil
}

func (c *Client) Configure(ctx context.Context, cloneMoref, mac string, entries []guestinfo.Entry, nicLabel string) error {
	if err := validateGuestInfoEntries(entries); err != nil {
		return err
	}
	clone, err := c.vm(cloneMoref)
	if err != nil {
		return err
	}
	devices, err := clone.Device(ctx)
	if err != nil {
		return err
	}
	cards := devices.SelectByType((*types.VirtualEthernetCard)(nil))
	var card types.BaseVirtualDevice
	if nicLabel != "" {
		card = devices.Find(nicLabel)
		if card == nil {
			return fmt.Errorf("requested NIC label was not found")
		}
		if _, ok := card.(types.BaseVirtualEthernetCard); !ok {
			return fmt.Errorf("requested device is not an ethernet card")
		}
	} else {
		if len(cards) != 1 {
			return fmt.Errorf("clone has ambiguous virtual ethernet devices; use --nic-label")
		}
		card = cards[0]
	}
	ethernet := card.(types.BaseVirtualEthernetCard).GetVirtualEthernetCard()
	if mac != "" && !strings.EqualFold(ethernet.MacAddress, mac) {
		return fmt.Errorf("clone NIC identity changed")
	}
	backing, err := c.targets.network.EthernetCardBackingInfo(ctx)
	if err != nil {
		return err
	}
	ethernet.Backing = backing
	ethernet.Connectable = &types.VirtualDeviceConnectInfo{AllowGuestControl: false, Connected: true, StartConnected: true}
	options := make([]types.BaseOptionValue, 0, len(entries))
	for _, entry := range entries {
		options = append(options, &types.OptionValue{Key: entry.Key, Value: entry.Value})
	}
	spec := types.VirtualMachineConfigSpec{ExtraConfig: options, DeviceChange: []types.BaseVirtualDeviceConfigSpec{&types.VirtualDeviceConfigSpec{Operation: types.VirtualDeviceConfigSpecOperationEdit, Device: card}}}
	task, err := clone.Reconfigure(ctx, spec)
	if err != nil {
		return err
	}
	_, err = task.WaitForResult(ctx)
	return err
}

func validateGuestInfoEntries(entries []guestinfo.Entry) error {
	expected := map[string]bool{"guestinfo.metadata": true, "guestinfo.metadata.encoding": true, "guestinfo.userdata": true, "guestinfo.userdata.encoding": true}
	seen := map[string]bool{}
	total := 0
	for _, entry := range entries {
		if !expected[entry.Key] || seen[entry.Key] {
			return fmt.Errorf("GuestInfo keys are invalid")
		}
		seen[entry.Key] = true
		total += len(entry.Key) + len(entry.Value)
		if len(entry.Value) > 24*1024 {
			return fmt.Errorf("GuestInfo value exceeds bound")
		}
	}
	if len(seen) != len(expected) || total > 40*1024 {
		return fmt.Errorf("GuestInfo total exceeds bound")
	}
	return nil
}

func (c *Client) PowerOn(ctx context.Context, moref string) error {
	vm, err := c.vm(moref)
	if err != nil {
		return err
	}
	task, err := vm.PowerOn(ctx)
	if err != nil {
		return err
	}
	_, err = task.WaitForResult(ctx)
	return err
}
func (c *Client) PowerOff(ctx context.Context, moref string) error {
	vm, err := c.vm(moref)
	if err != nil {
		return err
	}
	var properties mo.VirtualMachine
	if err := vm.Properties(ctx, vm.Reference(), []string{"runtime.powerState"}, &properties); err != nil {
		return err
	}
	if properties.Runtime.PowerState == types.VirtualMachinePowerStatePoweredOff {
		return nil
	}
	if properties.Runtime.PowerState != types.VirtualMachinePowerStatePoweredOn {
		return fmt.Errorf("clone has unsupported power state")
	}
	task, err := vm.PowerOff(ctx)
	if err != nil {
		return err
	}
	_, err = task.WaitForResult(ctx)
	return err
}
func (c *Client) Destroy(ctx context.Context, moref string) error {
	vm, err := c.vm(moref)
	if err != nil {
		return err
	}
	task, err := vm.Destroy(ctx)
	if err != nil {
		return err
	}
	_, err = task.WaitForResult(ctx)
	return err
}

func (c *Client) WaitIPv4(ctx context.Context, moref, mac string) (string, error) {
	vm, err := c.vm(moref)
	if err != nil {
		return "", err
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		var properties mo.VirtualMachine
		if err := vm.Properties(ctx, vm.Reference(), []string{"guest.toolsRunningStatus", "guest.net"}, &properties); err != nil {
			return "", err
		}
		if properties.Guest != nil && properties.Guest.ToolsRunningStatus == string(types.VirtualMachineToolsRunningStatusGuestToolsRunning) {
			var addresses []string
			for _, nic := range properties.Guest.Net {
				if !strings.EqualFold(nic.MacAddress, mac) {
					continue
				}
				for _, value := range nic.IpAddress {
					ip := net.ParseIP(value)
					if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
						addresses = append(addresses, ip.String())
					}
				}
			}
			if len(addresses) == 1 {
				return addresses[0], nil
			}
			if len(addresses) > 1 {
				return "", fmt.Errorf("selected clone NIC has ambiguous IPv4 addresses")
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *Client) Absent(ctx context.Context, moref string) (bool, error) {
	vm, err := c.vm(moref)
	if err != nil {
		return false, err
	}
	var properties mo.VirtualMachine
	err = vm.Properties(ctx, vm.Reference(), []string{"name"}, &properties)
	if err == nil {
		return false, nil
	}
	if fault.Is(err, &types.ManagedObjectNotFound{}) {
		return true, nil
	}
	return false, fmt.Errorf("exact-reference absence could not be verified: %w", err)
}
