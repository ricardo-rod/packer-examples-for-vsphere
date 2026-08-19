package vmlock

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type configMemoryBackend struct {
	mu              sync.Mutex
	state           ConfigStateV2
	mutations       int
	reads           int
	errorAfterApply bool
	failReadbacks   int
	failReadAt      map[int]bool
	badReadback     func(*ConfigStateV2)
	failRestore     bool
	restoreContexts []context.Context
	restoreActive   bool
}

func newConfigBackend() *configMemoryBackend {
	return &configMemoryBackend{state: ConfigStateV2{Identity: Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}, Annotation: "original", ChangeVersion: "1", ExtraConfig: []ExtraConfigEntryV2{{Key: "guestinfo.test", Value: "kept"}}}}
}

func (b *configMemoryBackend) ReadConfigStateV2(ctx context.Context, _ string) (ConfigStateV2, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.reads++
	if err := ctx.Err(); err != nil {
		return ConfigStateV2{}, err
	}
	if b.failReadbacks > 0 {
		b.failReadbacks--
		return ConfigStateV2{}, errors.New("readback failed")
	}
	if b.failReadAt[b.reads] {
		return ConfigStateV2{}, errors.New("readback failed")
	}
	state := b.state
	state.ExtraConfig = append([]ExtraConfigEntryV2(nil), state.ExtraConfig...)
	if b.badReadback != nil {
		b.badReadback(&state)
	}
	return state, nil
}

func (b *configMemoryBackend) CASConfigV2(ctx context.Context, _ string, version, annotation, value string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mutations++
	if version != b.state.ChangeVersion {
		return ErrConfigContended
	}
	b.state.Annotation = annotation
	b.state.ExtraConfig = append(b.state.ExtraConfig, ExtraConfigEntryV2{Key: ReservedKeyV2, Value: value})
	b.state.ChangeVersion += "a"
	if b.errorAfterApply {
		return errors.New("task outcome unknown")
	}
	return nil
}

func (b *configMemoryBackend) RestoreConfigV2(ctx context.Context, _ string, version, annotation string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.restoreContexts = append(b.restoreContexts, ctx)
	b.restoreActive = ctx.Err() == nil
	b.mutations++
	if b.failRestore {
		return errors.New("restore failed")
	}
	if version != b.state.ChangeVersion {
		return ErrConfigContended
	}
	b.state.Annotation = annotation
	remaining := b.state.ExtraConfig[:0]
	for _, entry := range b.state.ExtraConfig {
		if entry.Key != ReservedKeyV2 {
			remaining = append(remaining, entry)
		}
	}
	b.state.ExtraConfig = remaining
	b.state.ChangeVersion += "r"
	return nil
}

type configMemoryWAL struct {
	record       ConfigWALV2
	creates      int
	updates      int
	failCreate   bool
	failUpdateAt map[int]bool
}

func (w *configMemoryWAL) CreateV2(record ConfigWALV2) error {
	w.creates++
	if w.failCreate {
		return errors.New("create failed")
	}
	w.record = record
	return nil
}
func (w *configMemoryWAL) UpdateV2(record ConfigWALV2) error {
	w.updates++
	if w.failUpdateAt[w.updates] {
		return errors.New("update failed")
	}
	w.record = record
	return nil
}

func configInputs() (Identity, time.Time, string) {
	return Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}, time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC), "0123456789abcdef0123456789abcdef"
}

func TestPrepareConfigPreflightV2RequiresCompletelyAbsentReservedKey(t *testing.T) {
	identity, started, operationID := configInputs()
	for _, entries := range [][]ExtraConfigEntryV2{
		{{Key: ReservedKeyV2, Value: "existing"}},
		{{Key: ReservedKeyV2, Value: "one"}, {Key: ReservedKeyV2, Value: "two"}},
		{{Key: ReservedKeyV2, Value: "{"}},
	} {
		backend := newConfigBackend()
		backend.state.ExtraConfig = entries
		if _, err := PrepareConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started); err == nil {
			t.Fatal("present reserved key was accepted")
		}
	}
}

func TestConfigPreflightV2HasTypedLoserAtomicOwnershipAndExactRestoration(t *testing.T) {
	backend, wal := newConfigBackend(), &configMemoryWAL{}
	identity, started, operationID := configInputs()
	result, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(45*time.Second).Format("20060102T150405Z"), wal)
	if err != nil {
		t.Fatal(err)
	}
	if result.Winner != "preflight-a" && result.Winner != "preflight-b" {
		t.Fatalf("winner=%q", result.Winner)
	}
	if result.AcquiredChangeVersion == "" || result.AcquiredChangeVersion == result.OriginalChangeVersion || result.RestoredChangeVersion == result.AcquiredChangeVersion {
		t.Fatalf("result=%+v", result)
	}
	if backend.state.Annotation != "original" || countReservedKey(backend.state.ExtraConfig) != 0 || backend.state.ExtraConfig[0].Value != "kept" || backend.mutations != 3 {
		t.Fatalf("state=%+v mutations=%d", backend.state, backend.mutations)
	}
	if wal.creates != 1 || wal.record.State != WALResolved {
		t.Fatalf("WAL=%+v", wal.record)
	}
}

func TestConfigCommitReconcilesUnknownAppliedOutcomeOnce(t *testing.T) {
	backend := newConfigBackend()
	identity, started, operationID := configInputs()
	leases, err := PrepareConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started)
	if err != nil {
		t.Fatal(err)
	}
	backend.errorAfterApply = true
	committed, err := commitConfigV2(context.Background(), backend, leases[0])
	if err != nil || committed.ChangeVersion == "" || backend.mutations != 1 {
		t.Fatalf("lease=%+v mutations=%d err=%v", committed, backend.mutations, err)
	}
}

func TestConfigCommitMismatchAndReadFailuresRemainUncertainWithoutRetry(t *testing.T) {
	identity, started, operationID := configInputs()
	tests := []struct {
		name      string
		configure func(*configMemoryBackend)
	}{
		{"read failure", func(b *configMemoryBackend) { b.failReadbacks = 2 }},
		{"identity", func(b *configMemoryBackend) { b.badReadback = func(s *ConfigStateV2) { s.Name = "foreign" } }},
		{"annotation", func(b *configMemoryBackend) { b.badReadback = func(s *ConfigStateV2) { s.Annotation = "foreign" } }},
		{"version", func(b *configMemoryBackend) { b.badReadback = func(s *ConfigStateV2) { s.ChangeVersion = "" } }},
		{"key count", func(b *configMemoryBackend) {
			b.badReadback = func(s *ConfigStateV2) { s.ExtraConfig = append(s.ExtraConfig, s.ExtraConfig[len(s.ExtraConfig)-1]) }
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			backend := newConfigBackend()
			leases, err := PrepareConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started)
			if err != nil {
				t.Fatal(err)
			}
			tt.configure(backend)
			if _, err := commitConfigV2(context.Background(), backend, leases[0]); err == nil || backend.mutations != 1 {
				t.Fatalf("mutations=%d err=%v", backend.mutations, err)
			}
		})
	}
}

func TestConfigRestorationUsesIndependentContextAndNoMutationRetry(t *testing.T) {
	backend := newConfigBackend()
	identity, started, operationID := configInputs()
	leases, err := PrepareConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := commitConfigV2(context.Background(), backend, leases[0])
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := restoreConfigV2(canceled, backend, lease); err != nil {
		t.Fatal(err)
	}
	if len(backend.restoreContexts) != 1 || !backend.restoreActive || backend.mutations != 2 {
		t.Fatalf("contexts=%d mutations=%d", len(backend.restoreContexts), backend.mutations)
	}
}

func TestConfigPreflightWALCreateFailureNeverMutates(t *testing.T) {
	backend, wal := newConfigBackend(), &configMemoryWAL{failCreate: true}
	identity, started, operationID := configInputs()
	if _, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal); err == nil || backend.mutations != 0 {
		t.Fatalf("mutations=%d err=%v", backend.mutations, err)
	}
}

func TestConfigPreflightAcquiredPersistenceFailureRestoresAndFailsClosed(t *testing.T) {
	backend, wal := newConfigBackend(), &configMemoryWAL{failUpdateAt: map[int]bool{1: true}}
	identity, started, operationID := configInputs()
	result, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "acquired", "restored", WALAcquired)
	if result.RestoredChangeVersion == "" || backend.state.Annotation != "original" || countReservedKey(backend.state.ExtraConfig) != 0 || backend.mutations != 3 || wal.record.State != WALResolved {
		t.Fatalf("result=%+v state=%+v WAL=%+v err=%v", result, backend.state, wal.record, err)
	}
}

func TestConfigPreflightUncertainPersistenceFailureStillRestoresAndRecordsResolved(t *testing.T) {
	backend := newConfigBackend()
	backend.failReadAt = map[int]bool{2: true, 3: true}
	wal := &configMemoryWAL{failUpdateAt: map[int]bool{1: true}}
	identity, started, operationID := configInputs()
	result, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "cas-outcome-uncertain", "restored", WALUncertain)
	if result.RestoredChangeVersion == "" || backend.state.Annotation != "original" || countReservedKey(backend.state.ExtraConfig) != 0 || backend.mutations != 3 || wal.record.State != WALResolved {
		t.Fatalf("result=%+v state=%+v WAL=%+v mutations=%d", result, backend.state, wal.record, backend.mutations)
	}
}

func TestConfigPreflightReconciledResolvedPersistenceFailureKeepsDurableUncertain(t *testing.T) {
	backend := newConfigBackend()
	backend.failReadAt = map[int]bool{2: true, 3: true}
	wal := &configMemoryWAL{failUpdateAt: map[int]bool{2: true}}
	identity, started, operationID := configInputs()
	result, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "cas-outcome-uncertain", "restored", WALResolved)
	if result.RestoredChangeVersion == "" || backend.state.Annotation != "original" || countReservedKey(backend.state.ExtraConfig) != 0 || backend.mutations != 3 || wal.record.State != WALUncertain {
		t.Fatalf("result=%+v state=%+v WAL=%+v mutations=%d", result, backend.state, wal.record, backend.mutations)
	}
}

func TestConfigPreflightUncertainPersistenceAndProviderRecoveryFailuresKeepDurableIntent(t *testing.T) {
	backend := newConfigBackend()
	backend.failReadAt = map[int]bool{2: true, 3: true, 4: true}
	wal := &configMemoryWAL{failUpdateAt: map[int]bool{1: true}}
	identity, started, operationID := configInputs()
	_, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "cas-outcome-uncertain", "failed", WALUncertain)
	if backend.state.Annotation == "original" || countReservedKey(backend.state.ExtraConfig) != 1 || backend.mutations != 2 || wal.record.State != WALIntent {
		t.Fatalf("state=%+v WAL=%+v mutations=%d", backend.state, wal.record, backend.mutations)
	}
}

func TestConfigPreflightAcquiredAndUncertainPersistenceFailuresTakePrecedenceOverFailedRecovery(t *testing.T) {
	backend := newConfigBackend()
	backend.failRestore = true
	wal := &configMemoryWAL{failUpdateAt: map[int]bool{1: true, 2: true}}
	identity, started, operationID := configInputs()
	_, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "acquired", "failed", WALAcquired, WALUncertain)
	if backend.state.Annotation == "original" || countReservedKey(backend.state.ExtraConfig) != 1 || backend.mutations != 3 || wal.record.State != WALIntent {
		t.Fatalf("state=%+v WAL=%+v mutations=%d", backend.state, wal.record, backend.mutations)
	}
}

func TestConfigPreflightRestorationAndUncertainPersistenceFailuresKeepDurableAcquired(t *testing.T) {
	backend := newConfigBackend()
	backend.failRestore = true
	wal := &configMemoryWAL{failUpdateAt: map[int]bool{2: true}}
	identity, started, operationID := configInputs()
	_, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "restoration-failed", "failed", WALUncertain)
	if backend.state.Annotation == "original" || countReservedKey(backend.state.ExtraConfig) != 1 || backend.mutations != 3 || wal.record.State != WALAcquired {
		t.Fatalf("state=%+v WAL=%+v mutations=%d", backend.state, wal.record, backend.mutations)
	}
}

func TestConfigPreflightFinalResolvedPersistenceFailureKeepsDurableAcquiredAfterExactRestoration(t *testing.T) {
	backend := newConfigBackend()
	wal := &configMemoryWAL{failUpdateAt: map[int]bool{2: true}}
	identity, started, operationID := configInputs()
	result, err := RunConfigPreflightV2(context.Background(), backend, identity, operationID, "run", "probe", started, started.Add(time.Second).Format("20060102T150405Z"), wal)
	assertConfigRecoveryRequired(t, err, "restored", "restored", WALResolved)
	if result.RestoredChangeVersion == "" || backend.state.Annotation != "original" || countReservedKey(backend.state.ExtraConfig) != 0 || backend.mutations != 3 || wal.record.State != WALAcquired {
		t.Fatalf("result=%+v state=%+v WAL=%+v mutations=%d", result, backend.state, wal.record, backend.mutations)
	}
}

func assertConfigRecoveryRequired(t *testing.T, err error, operation, recovery string, persistence ...string) {
	t.Helper()
	if !errors.Is(err, ErrConfigRecoveryRequired) {
		t.Fatalf("error is not recovery-required: %v", err)
	}
	var classified *ConfigRecoveryRequiredError
	if !errors.As(err, &classified) {
		t.Fatalf("error classification is unavailable: %v", err)
	}
	if classified.OperationOutcome != operation || classified.ProviderRecovery != recovery || !equalStrings(classified.WALPersistenceFailures, persistence) {
		t.Fatalf("classification=%+v", classified)
	}
	if strings.Contains(err.Error(), ReservedKeyV2) || strings.Contains(err.Error(), "original") {
		t.Fatalf("error leaked provider values: %v", err)
	}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
