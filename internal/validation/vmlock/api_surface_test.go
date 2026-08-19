package vmlock_test

import (
	"reflect"
	"testing"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
)

func TestCommitRequiresDurableIntentHandle(t *testing.T) {
	commit := reflect.TypeOf(vmlock.Commit)
	handle := reflect.TypeOf(vmlock.IntentHandle{})
	if commit.NumIn() != 4 || commit.In(3) != handle {
		t.Fatalf("Commit signature permits WAL bypass: %v", commit)
	}
}
