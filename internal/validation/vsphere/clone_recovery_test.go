package vsphere

import (
	"context"
	"errors"
	"testing"

	"github.com/vmware/govmomi/vim25/types"
)

func TestRecoverCloneTaskGetsDelayedResultWhenCancelUnsupported(t *testing.T) {
	result := types.ManagedObjectReference{Type: "VirtualMachine", Value: "vm-900"}
	cancelled := false
	info, unknown := recoverCloneTask(func(context.Context) (*types.TaskInfo, error) { return &types.TaskInfo{Result: result}, nil }, func(context.Context) error { cancelled = true; return errors.New("cancel unsupported") })
	if unknown || !cancelled || info.Result != result {
		t.Fatalf("info=%#v unknown=%v cancelled=%v", info, unknown, cancelled)
	}
}

func TestRecoverCloneTaskReportsProviderOutage(t *testing.T) {
	_, unknown := recoverCloneTask(func(context.Context) (*types.TaskInfo, error) { return nil, errors.New("provider unavailable") }, func(context.Context) error { return errors.New("provider unavailable") })
	if !unknown {
		t.Fatal("unknown task outcome was treated as resolved")
	}
}
