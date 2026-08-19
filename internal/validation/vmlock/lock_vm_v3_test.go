package vmlock

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockVMMemoryBackendV3 struct {
	mu                  sync.Mutex
	state               LockVMStateV3
	target              Identity
	mutations           int
	reads               int
	targetReads         int
	errorAfterApply     bool
	failReadAt          map[int]bool
	badReadback         func(*LockVMStateV3)
	failRestore         bool
	restoreContextAlive bool
}

func newLockVMBackendV3() *lockVMMemoryBackendV3 {
	authority := Identity{Moref: "vm-100", Name: "packer-validation-lock-v3", BIOSUUID: "lock-bios", InstanceUUID: "lock-instance"}
	target := Identity{Moref: "vm-101", Name: "candidate-template", BIOSUUID: "target-bios", InstanceUUID: "target-instance"}
	return &lockVMMemoryBackendV3{state: LockVMStateV3{Authority: authority, ChangeVersion: "1", ExtraConfig: []ExtraConfigEntryV3{{Key: "guestinfo.unrelated", Value: "kept"}}}, target: target}
}

func (b *lockVMMemoryBackendV3) ReadLockAuthorityV3(ctx context.Context, _ string) (LockVMStateV3, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	if err := ctx.Err(); err != nil {
		return LockVMStateV3{}, err
	}
	if b.failReadAt[b.reads] {
		return LockVMStateV3{}, errors.New("read failed")
	}
	state := b.state
	state.ExtraConfig = append([]ExtraConfigEntryV3(nil), state.ExtraConfig...)
	if b.badReadback != nil {
		b.badReadback(&state)
	}
	return state, nil
}

func (b *lockVMMemoryBackendV3) ReadTargetCandidateV3(ctx context.Context, _ string) (Identity, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.targetReads++
	if err := ctx.Err(); err != nil {
		return Identity{}, err
	}
	return b.target, nil
}

func (b *lockVMMemoryBackendV3) CASLockExtraConfigV3(ctx context.Context, _ string, version, value string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mutations++
	if value == "" {
		b.restoreContextAlive = ctx.Err() == nil
		if b.failRestore {
			return errors.New("restore failed")
		}
	}
	if version != b.state.ChangeVersion {
		return ErrLockVMContendedV3
	}
	if value == "" {
		remaining := b.state.ExtraConfig[:0]
		for _, entry := range b.state.ExtraConfig {
			if entry.Key != ReservedKeyV3 {
				remaining = append(remaining, entry)
			}
		}
		b.state.ExtraConfig = remaining
		b.state.ChangeVersion += "r"
	} else {
		b.state.ExtraConfig = append(b.state.ExtraConfig, ExtraConfigEntryV3{Key: ReservedKeyV3, Value: value})
		b.state.ChangeVersion += "a"
	}
	if b.errorAfterApply {
		return errors.New("task outcome unknown")
	}
	return nil
}

type lockVMMemoryWALV3 struct {
	record       LockVMWALV3
	creates      int
	updates      int
	failCreate   bool
	failUpdateAt map[int]bool
}

func (w *lockVMMemoryWALV3) CreateV3(record LockVMWALV3) error {
	w.creates++
	if w.failCreate {
		return errors.New("create failed")
	}
	w.record = record
	return nil
}

func (w *lockVMMemoryWALV3) UpdateV3(record LockVMWALV3) error {
	w.updates++
	if w.failUpdateAt[w.updates] {
		return errors.New("update failed")
	}
	w.record = record
	return nil
}

func (w *lockVMMemoryWALV3) LoadV3() (LockVMWALV3, error) {
	if w.record.SchemaVersion == 0 {
		return LockVMWALV3{}, errors.New("missing WAL")
	}
	return w.record, nil
}

func lockVMInputsV3() (Identity, Identity, time.Time, string, string) {
	backend := newLockVMBackendV3()
	started := time.Now().UTC().Truncate(time.Second)
	return backend.state.Authority, backend.target, started, started.Add(45 * time.Second).Format("20060102T150405Z"), "0123456789abcdef0123456789abcdef"
}

func TestPrepareLockVMPreflightV3RejectsIdentityAndReservedKeyHazards(t *testing.T) {
	authority, target, started, deadline, operationID := lockVMInputsV3()
	tests := []struct {
		name      string
		configure func(*lockVMMemoryBackendV3, *Identity, *Identity)
	}{
		{"authority identity", func(b *lockVMMemoryBackendV3, a, _ *Identity) { a.Name = "wrong" }},
		{"target identity", func(b *lockVMMemoryBackendV3, _, target *Identity) { target.Name = "wrong" }},
		{"same authority and target", func(_ *lockVMMemoryBackendV3, _, target *Identity) { target.Moref = authority.Moref }},
		{"preexisting key", func(b *lockVMMemoryBackendV3, _, _ *Identity) {
			b.state.ExtraConfig = []ExtraConfigEntryV3{{Key: ReservedKeyV3, Value: "existing"}}
		}},
		{"duplicate key", func(b *lockVMMemoryBackendV3, _, _ *Identity) {
			b.state.ExtraConfig = []ExtraConfigEntryV3{{Key: ReservedKeyV3, Value: "one"}, {Key: ReservedKeyV3, Value: "two"}}
		}},
		{"malformed entry", func(b *lockVMMemoryBackendV3, _, _ *Identity) {
			b.state.ExtraConfig = []ExtraConfigEntryV3{{Key: "", Value: "value"}}
		}},
		{"noncanonical preexisting value", func(b *lockVMMemoryBackendV3, _, _ *Identity) {
			b.state.ExtraConfig = []ExtraConfigEntryV3{{Key: ReservedKeyV3, Value: "{"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newLockVMBackendV3()
			a, candidate := authority, target
			tt.configure(backend, &a, &candidate)
			if _, err := PrepareLockVMPreflightV3(context.Background(), backend, a, candidate, operationID, "run", "probe", started, deadline); err == nil || backend.mutations != 0 {
				t.Fatalf("mutations=%d err=%v", backend.mutations, err)
			}
		})
	}
}

func TestLockVMPreflightV3ExactWinnerTargetBindingAndRestoration(t *testing.T) {
	backend, wal := newLockVMBackendV3(), &lockVMMemoryWALV3{}
	authority, target, started, deadline, operationID := lockVMInputsV3()
	result, err := RunLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline, wal)
	if err != nil {
		t.Fatal(err)
	}
	if result.Winner != "preflight-a" && result.Winner != "preflight-b" || result.AcquiredChangeVersion == result.OriginalChangeVersion || result.RestoredChangeVersion == result.AcquiredChangeVersion {
		t.Fatalf("result=%+v", result)
	}
	if backend.mutations != 3 || countLockKeyV3(backend.state.ExtraConfig) != 0 || backend.state.ExtraConfig[0].Value != "kept" || backend.target != target {
		t.Fatalf("state=%+v target=%+v mutations=%d", backend.state, backend.target, backend.mutations)
	}
	if wal.creates != 1 || wal.updates != 2 || wal.record.State != WALResolved || wal.record.RestorationReservedKeyCount == nil || *wal.record.RestorationReservedKeyCount != 0 || !wal.record.RestorationAuthorityIdentityExact || !wal.record.RestorationTargetIdentityExact {
		t.Fatalf("WAL=%+v", wal.record)
	}
}

func TestLockVMCommitV3ReconcilesTaskAndReadbackAmbiguityOnce(t *testing.T) {
	for _, tt := range []struct {
		name          string
		expectedReads int
		configure     func(*lockVMMemoryBackendV3)
	}{
		{"task error after apply", 2, func(b *lockVMMemoryBackendV3) { b.errorAfterApply = true }},
		{"nil success readback failure", 3, func(b *lockVMMemoryBackendV3) { b.failReadAt = map[int]bool{2: true} }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			backend := newLockVMBackendV3()
			authority, target, started, deadline, operationID := lockVMInputsV3()
			leases, err := PrepareLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline)
			if err != nil {
				t.Fatal(err)
			}
			tt.configure(backend)
			committed, err := commitLockVMV3(context.Background(), backend, leases[0], started.Add(45*time.Second))
			if err != nil || committed.ChangeVersion == "" || backend.mutations != 1 || backend.reads != tt.expectedReads {
				t.Fatalf("lease=%+v reads=%d mutations=%d err=%v", committed, backend.reads, backend.mutations, err)
			}
		})
	}
}

func TestLockVMCommitV3MismatchAndReadFailuresRemainUncertainWithoutRetry(t *testing.T) {
	authority, target, started, deadline, operationID := lockVMInputsV3()
	tests := []struct {
		name      string
		configure func(*lockVMMemoryBackendV3)
	}{
		{"reads", func(b *lockVMMemoryBackendV3) { b.failReadAt = map[int]bool{2: true, 3: true} }},
		{"identity", func(b *lockVMMemoryBackendV3) {
			b.badReadback = func(s *LockVMStateV3) { s.Authority.Name = "foreign" }
		}},
		{"version", func(b *lockVMMemoryBackendV3) { b.badReadback = func(s *LockVMStateV3) { s.ChangeVersion = "" } }},
		{"key", func(b *lockVMMemoryBackendV3) {
			b.badReadback = func(s *LockVMStateV3) { s.ExtraConfig[len(s.ExtraConfig)-1].Value = "foreign" }
		}},
		{"duplicate key", func(b *lockVMMemoryBackendV3) {
			b.badReadback = func(s *LockVMStateV3) { s.ExtraConfig = append(s.ExtraConfig, s.ExtraConfig[len(s.ExtraConfig)-1]) }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newLockVMBackendV3()
			leases, err := PrepareLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline)
			if err != nil {
				t.Fatal(err)
			}
			tt.configure(backend)
			if _, err := commitLockVMV3(context.Background(), backend, leases[0], started.Add(45*time.Second)); err == nil || backend.mutations != 1 {
				t.Fatalf("mutations=%d err=%v", backend.mutations, err)
			}
		})
	}
}

func TestLockVMRestorationV3UsesIndependentContextAndOneMutation(t *testing.T) {
	backend := newLockVMBackendV3()
	authority, target, started, deadline, operationID := lockVMInputsV3()
	leases, err := PrepareLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := commitLockVMV3(context.Background(), backend, leases[0], started.Add(45*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := restoreLockVMV3(canceled, backend, lease, started.Add(45*time.Second)); err != nil {
		t.Fatal(err)
	}
	if !backend.restoreContextAlive || backend.mutations != 2 || countLockKeyV3(backend.state.ExtraConfig) != 0 {
		t.Fatalf("active=%v mutations=%d state=%+v", backend.restoreContextAlive, backend.mutations, backend.state)
	}
}

func TestLockVMRestorationV3ReconcilesAppliedTaskErrorWithoutRetry(t *testing.T) {
	backend := newLockVMBackendV3()
	authority, target, started, deadline, operationID := lockVMInputsV3()
	leases, err := PrepareLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := commitLockVMV3(context.Background(), backend, leases[0], started.Add(45*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	backend.errorAfterApply = true
	if _, err := restoreLockVMV3(context.Background(), backend, lease, started.Add(45*time.Second)); err != nil {
		t.Fatal(err)
	}
	if backend.mutations != 2 || countLockKeyV3(backend.state.ExtraConfig) != 0 {
		t.Fatalf("mutations=%d state=%+v", backend.mutations, backend.state)
	}
}

func TestLockVMPreflightV3WALFailuresFailClosedAndStillRestore(t *testing.T) {
	authority, target, started, deadline, operationID := lockVMInputsV3()
	backend := newLockVMBackendV3()
	if _, err := RunLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline, &lockVMMemoryWALV3{failCreate: true}); err == nil || backend.mutations != 0 {
		t.Fatalf("create failure mutations=%d err=%v", backend.mutations, err)
	}
	backend = newLockVMBackendV3()
	wal := &lockVMMemoryWALV3{failUpdateAt: map[int]bool{1: true}}
	result, err := RunLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline, wal)
	var classified *LockVMRecoveryRequiredErrorV3
	if !errors.Is(err, ErrLockVMRecoveryRequiredV3) || !errors.As(err, &classified) || result.RestoredChangeVersion == "" || backend.mutations != 3 || countLockKeyV3(backend.state.ExtraConfig) != 0 || !equalStrings(classified.WALPersistenceFailures, []string{WALAcquired}) {
		t.Fatalf("result=%+v state=%+v classification=%+v err=%v", result, backend.state, classified, err)
	}
	if strings.Contains(err.Error(), ReservedKeyV3) || strings.Contains(err.Error(), "kept") {
		t.Fatalf("error leaked values: %v", err)
	}
}

func TestLockVMPreflightV3AllPostPublicationUpdateFailuresAreClassified(t *testing.T) {
	authority, target, started, deadline, operationID := lockVMInputsV3()
	tests := []struct {
		name        string
		failUpdates map[int]bool
		failRestore bool
		operation   string
		recovery    string
		failures    []string
	}{
		{"resolved update", map[int]bool{2: true}, false, "restored", "restored", []string{WALResolved}},
		{"uncertain update after restoration failure", map[int]bool{2: true}, true, "restoration-failed", "failed", []string{WALUncertain}},
		{"acquired and uncertain updates", map[int]bool{1: true, 2: true}, true, "acquired", "failed", []string{WALAcquired, WALUncertain}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newLockVMBackendV3()
			backend.failRestore = tt.failRestore
			wal := &lockVMMemoryWALV3{failUpdateAt: tt.failUpdates}
			_, err := RunLockVMPreflightV3(context.Background(), backend, authority, target, operationID, "run", "probe", started, deadline, wal)
			var classified *LockVMRecoveryRequiredErrorV3
			if !errors.As(err, &classified) || classified.OperationOutcome != tt.operation || classified.ProviderRecovery != tt.recovery || !equalStrings(classified.WALPersistenceFailures, tt.failures) {
				t.Fatalf("classification=%+v err=%v", classified, err)
			}
			if backend.mutations != 3 {
				t.Fatalf("mutation retries detected: %d", backend.mutations)
			}
		})
	}
}

func TestLockVMV3ContextsNeverExceedHardDeadline(t *testing.T) {
	hardDeadline := time.Now().Add(2 * time.Second)
	ctx, cancel := boundedLockVMContextV3(context.Background(), 10*time.Second, hardDeadline, true)
	defer cancel()
	actual, ok := ctx.Deadline()
	if !ok || actual.After(hardDeadline) {
		t.Fatalf("deadline=%v hard=%v", actual, hardDeadline)
	}
}

func TestProductionLockVMV3AcquireVerifyReleaseAndStableProof(t *testing.T) {
	backend, store := newLockVMBackendV3(), &lockVMMemoryWALV3{}
	authority, target, started, deadline, operationID := lockVMInputsV3()
	status, err := AcquireLockVMV3(context.Background(), backend, authority, target, operationID, "run", "validation", started, deadline, store)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != WALAcquired || status.ReservedKeyCount != 1 || status.AcquisitionProofSHA256 == "" || backend.mutations != 1 {
		t.Fatalf("status=%+v mutations=%d", status, backend.mutations)
	}
	binding := LockVMBindingV3{Authority: authority, Target: target, OperationID: operationID, OwnerValueSHA256: status.OwnerValueSHA256, AcquisitionProofSHA256: status.AcquisitionProofSHA256}
	if _, err := VerifyOwnedLockVMV3(context.Background(), backend, store, binding); err != nil {
		t.Fatal(err)
	}
	released, err := ReleaseOwnedLockVMV3(context.Background(), backend, store, binding, time.Now().Add(45*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if released.State != WALResolved || released.ReservedKeyCount != 0 || released.AcquisitionProofSHA256 != status.AcquisitionProofSHA256 || backend.mutations != 2 || countLockKeyV3(backend.state.ExtraConfig) != 0 {
		t.Fatalf("released=%+v state=%+v mutations=%d", released, backend.state, backend.mutations)
	}
}

func TestProductionLockVMV3ExactBindingAndWALUpdateFailuresFailClosed(t *testing.T) {
	authority, target, started, deadline, operationID := lockVMInputsV3()
	backend := newLockVMBackendV3()
	store := &lockVMMemoryWALV3{failUpdateAt: map[int]bool{1: true}}
	status, err := AcquireLockVMV3(context.Background(), backend, authority, target, operationID, "run", "promotion", started, deadline, store)
	if !errors.Is(err, ErrLockVMRecoveryRequiredV3) || status.State != WALResolved || backend.mutations != 2 || countLockKeyV3(backend.state.ExtraConfig) != 0 {
		t.Fatalf("status=%+v mutations=%d err=%v", status, backend.mutations, err)
	}

	backend, store = newLockVMBackendV3(), &lockVMMemoryWALV3{}
	status, err = AcquireLockVMV3(context.Background(), backend, authority, target, operationID, "run", "promotion", started, deadline, store)
	if err != nil {
		t.Fatal(err)
	}
	binding := LockVMBindingV3{Authority: authority, Target: target, OperationID: operationID, OwnerValueSHA256: status.OwnerValueSHA256, AcquisitionProofSHA256: status.AcquisitionProofSHA256}
	wrong := binding
	wrong.AcquisitionProofSHA256 = strings.Repeat("0", 64)
	if _, err := ReleaseOwnedLockVMV3(context.Background(), backend, store, wrong, time.Now().Add(45*time.Second)); err == nil || backend.mutations != 1 {
		t.Fatalf("wrong binding mutated authority: mutations=%d err=%v", backend.mutations, err)
	}
	store.failUpdateAt = map[int]bool{2: true}
	resolved, err := ReleaseOwnedLockVMV3(context.Background(), backend, store, binding, time.Now().Add(45*time.Second))
	if !errors.Is(err, ErrLockVMRecoveryRequiredV3) || resolved.State != WALResolved || countLockKeyV3(backend.state.ExtraConfig) != 0 {
		t.Fatalf("resolved=%+v state=%+v err=%v", resolved, backend.state, err)
	}
	store.failUpdateAt = nil
	reconciled, err := ReleaseOwnedLockVMV3(context.Background(), backend, store, binding, time.Now().Add(45*time.Second))
	if err != nil || reconciled.State != WALResolved || backend.mutations != 2 || store.record.State != WALResolved {
		t.Fatalf("reconciled=%+v mutations=%d WAL=%+v err=%v", reconciled, backend.mutations, store.record, err)
	}
}
