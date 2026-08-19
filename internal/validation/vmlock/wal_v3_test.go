package vmlock

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lockVMWALFixtureV3(t *testing.T, state string) LockVMWALV3 {
	t.Helper()
	backend := newLockVMBackendV3()
	authority, target, started, deadline, operationID := lockVMInputsV3()
	leases, err := PrepareLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline)
	if err != nil {
		t.Fatal(err)
	}
	wal := NewLockVMWALV3(operationID, "run", started.Format("20060102T150405Z"), deadline, leases)
	wal.State = state
	switch state {
	case WALAcquired:
		wal.Winner, wal.AcquiredChangeVersion = "preflight-a", "2"
		setLockVMAcquisitionProofV3(&wal, LockVMLeaseV3{Name: wal.Winner, Authority: wal.Authority, Target: wal.Target, Value: wal.Intents[0].Value, OriginalChangeVersion: wal.OriginalChangeVersion, ChangeVersion: wal.AcquiredChangeVersion})
	case WALFailed:
		wal.Failure = "definitive failure"
	case WALUncertain:
		wal.Failure = "unknown outcome"
	case WALResolved:
		zero := 0
		wal.Winner, wal.AcquiredChangeVersion, wal.RestoredChangeVersion = "preflight-a", "2", "3"
		setLockVMAcquisitionProofV3(&wal, LockVMLeaseV3{Name: wal.Winner, Authority: wal.Authority, Target: wal.Target, Value: wal.Intents[0].Value, OriginalChangeVersion: wal.OriginalChangeVersion, ChangeVersion: wal.AcquiredChangeVersion})
		wal.RestorationReservedKeyCount = &zero
		wal.RestorationAuthorityIdentityExact = true
		wal.RestorationTargetIdentityExact = true
	}
	return wal
}

func TestLockVMWALV3CanonicalStateAndRestorationProofMatrix(t *testing.T) {
	for _, state := range []string{WALIntent, WALAcquired, WALFailed, WALUncertain, WALResolved} {
		if err := validateLockVMWALV3(lockVMWALFixtureV3(t, state)); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
	}
	wal := lockVMWALFixtureV3(t, WALResolved)
	*wal.RestorationReservedKeyCount = 1
	if validateLockVMWALV3(wal) == nil {
		t.Fatal("nonzero restored key count accepted")
	}
	wal = lockVMWALFixtureV3(t, WALUncertain)
	wal.Failure = strings.Repeat("x", MaxWALFailureBytes+1)
	if validateLockVMWALV3(wal) == nil {
		t.Fatal("oversize failure accepted")
	}
}

func TestWALV1V2V3LoadersMutuallyRejectSchemas(t *testing.T) {
	directory := t.TempDir()
	v1Path, v2Path, v3Path := filepath.Join(directory, "v1.json"), filepath.Join(directory, "v2.json"), filepath.Join(directory, "v3.json")
	if err := writeWAL(v1Path, walFixture(t, "acquire", WALIntent), true); err != nil {
		t.Fatal(err)
	}
	if err := (FileConfigWALV2{Path: v2Path}).CreateV2(configWALFixture(t, WALIntent)); err != nil {
		t.Fatal(err)
	}
	if err := (FileLockVMWALV3{Path: v3Path}).CreateV3(lockVMWALFixtureV3(t, WALIntent)); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		load func() error
	}{
		{"v1 rejects v3", func() error { _, err := LoadWAL(v3Path); return err }},
		{"v2 rejects v3", func() error { _, err := LoadConfigWALV2(v3Path); return err }},
		{"v3 rejects v1", func() error { _, err := LoadLockVMWALV3(v1Path); return err }},
		{"v3 rejects v2", func() error { _, err := LoadLockVMWALV3(v2Path); return err }},
	} {
		if err := test.load(); err == nil {
			t.Fatalf("%s accepted wrong schema", test.name)
		}
	}
	if _, err := LoadWAL(v1Path); err != nil {
		t.Fatalf("v1 fixture changed: %v", err)
	}
	if _, err := LoadConfigWALV2(v2Path); err != nil {
		t.Fatalf("v2 fixture changed: %v", err)
	}
	if _, err := LoadLockVMWALV3(v3Path); err != nil {
		t.Fatalf("v3 fixture unreadable: %v", err)
	}
	info, err := os.Stat(v3Path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", info.Mode().Perm(), err)
	}
}
