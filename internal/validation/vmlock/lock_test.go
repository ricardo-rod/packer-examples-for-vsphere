package vmlock

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryBackend struct {
	mu                          sync.Mutex
	state                       State
	failRelease                 bool
	acquireErrorAfterApply      bool
	releaseErrorAfterApply      bool
	forceContended              bool
	reconciliationReadError     bool
	reconciliationAnnotation    bool
	reconciliationEmptyVersion  bool
	reconciliationIdentity      bool
	reconciliationUnchanged     bool
	acquisitionReadbackFailure  bool
	expireImmediateReadAfterCAS bool
	badRestoreIdentity          bool
	badRestoreVersion           bool
	failNextRead                bool
	readFailures                int
	casCalls                    int
	readCalls                   int
	cancelOnCAS                 context.CancelFunc
	lastCASContext              context.Context
}

type memoryWAL struct {
	record       WAL
	creates      int
	updates      int
	failCreate   bool
	failUpdates  int
	failUpdateAt int
}

func (m *memoryWAL) Create(wal WAL) error {
	m.creates++
	if m.failCreate {
		return errors.New("WAL create failed")
	}
	m.record = wal
	return nil
}

func (m *memoryWAL) Update(wal WAL) error {
	m.updates++
	if m.failUpdates > 0 {
		m.failUpdates--
		return errors.New("WAL update failed")
	}
	if m.failUpdateAt == m.updates {
		return errors.New("WAL update failed")
	}
	m.record = wal
	return nil
}

func (m *memoryWAL) Load() (WAL, error) {
	if m.creates == 0 {
		return WAL{}, errors.New("WAL is unavailable")
	}
	return m.record, nil
}

func acquireWithMemoryWAL(ctx context.Context, b Backend, moref, runID, actor string, started time.Time) (Lease, error) {
	lease, err := Prepare(ctx, b, moref, runID, actor, started)
	if err != nil {
		return Lease{}, err
	}
	store := &memoryWAL{}
	wal := NewWAL("acquire", "0123456789abcdef0123456789abcdef", runID, started.UTC().Format("20060102T150405Z"), started.UTC().Add(time.Minute).Format("20060102T150405Z"), lease)
	intent, err := publishIntent(store, wal)
	if err != nil {
		return Lease{}, err
	}
	outcome, err := Commit(ctx, b, lease, intent)
	return outcome.Lease, err
}

func preparedCommit(t *testing.T, b Backend) (Lease, IntentHandle) {
	t.Helper()
	started := time.Now()
	lease, err := Prepare(context.Background(), b, "vm-101", "run", "validation", started)
	if err != nil {
		t.Fatal(err)
	}
	wal := NewWAL("acquire", "0123456789abcdef0123456789abcdef", "run", lease.Record.StartedAt, started.UTC().Add(time.Minute).Format("20060102T150405Z"), lease)
	intent, err := publishIntent(&memoryWAL{}, wal)
	if err != nil {
		t.Fatal(err)
	}
	return lease, intent
}

type barrierBackend struct {
	*memoryBackend
	muReads sync.Mutex
	reads   int
	ready   chan struct{}
}

func (b *barrierBackend) ReadLockState(ctx context.Context, moref string) (State, error) {
	b.memoryBackend.mu.Lock()
	state := b.memoryBackend.state
	b.memoryBackend.mu.Unlock()
	b.muReads.Lock()
	b.reads++
	read := b.reads
	if read == 2 {
		close(b.ready)
	}
	b.muReads.Unlock()
	if read <= 2 {
		<-b.ready
	}
	return state, nil
}

func (m *memoryBackend) ReadLockState(ctx context.Context, _ string) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.readCalls++
	if err := ctx.Err(); err != nil {
		return State{}, err
	}
	if m.expireImmediateReadAfterCAS && ctx == m.lastCASContext {
		m.expireImmediateReadAfterCAS = false
		return State{}, context.DeadlineExceeded
	}
	if m.failNextRead {
		m.failNextRead = false
		return State{}, errors.New("readback failed")
	}
	if m.readFailures > 0 {
		m.readFailures--
		return State{}, errors.New("readback failed")
	}
	return m.state, nil
}

func (m *memoryBackend) CASAnnotation(ctx context.Context, _ string, version, annotation string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.casCalls++
	m.lastCASContext = ctx
	restoration := strings.Contains(m.state.Annotation, Delimiter) && !strings.Contains(annotation, Delimiter)
	if m.forceContended {
		return ErrContended
	}
	if version != m.state.ChangeVersion {
		return ErrContended
	}
	if m.failRelease && restoration {
		return errors.New("release failed")
	}
	m.state.Annotation = annotation
	if (restoration && m.badRestoreVersion) || m.reconciliationUnchanged {
		// Preserve the winner version to simulate an invalid restoration readback.
	} else {
		m.state.ChangeVersion += "x"
	}
	if restoration && m.badRestoreIdentity {
		m.state.Name = "foreign"
	}
	if !restoration && m.acquisitionReadbackFailure {
		m.readFailures = 2
	}
	errorAfterApply := (!restoration && m.acquireErrorAfterApply) || (restoration && m.releaseErrorAfterApply)
	if errorAfterApply || m.expireImmediateReadAfterCAS {
		if m.reconciliationReadError {
			m.failNextRead = true
		}
		if m.reconciliationAnnotation {
			m.state.Annotation = "foreign"
		}
		if m.reconciliationEmptyVersion {
			m.state.ChangeVersion = ""
		}
		if m.reconciliationIdentity {
			m.state.Name = "foreign"
		}
	}
	if m.cancelOnCAS != nil {
		cancel := m.cancelOnCAS
		m.cancelOnCAS = nil
		cancel()
	}
	if errorAfterApply {
		return errors.New("CAS response lost")
	}
	return nil
}

func backend() *memoryBackend {
	return &memoryBackend{state: State{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance", Annotation: "original", ChangeVersion: "1"}}
}

func TestConcurrentAcquireHasOneWinner(t *testing.T) {
	b := &barrierBackend{memoryBackend: backend(), ready: make(chan struct{})}
	started := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, run := range []string{"run-a", "run-b"} {
		go func(runID string) {
			<-start
			_, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", runID, "validation", started)
			results <- err
		}(run)
	}
	close(start)
	successes := 0
	for range 2 {
		if <-results == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("successful contenders = %d", successes)
	}
}

func TestReleasePreservesOriginalAnnotationAndRejectsMutation(t *testing.T) {
	b := backend()
	lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run-a", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Release(context.Background(), b, "vm-101", lease); err != nil {
		t.Fatal(err)
	}
	if b.state.Annotation != "original" {
		t.Fatalf("annotation = %q", b.state.Annotation)
	}
	lease, err = acquireWithMemoryWAL(context.Background(), b, "vm-101", "run-b", "promotion", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.state.Annotation = "foreign"
	if _, err := Release(context.Background(), b, "vm-101", lease); err == nil {
		t.Fatal("foreign annotation was clobbered")
	}
}

func TestCleanupStaleRequiresIdentityAgeAndCAS(t *testing.T) {
	b := backend()
	now := time.Date(2026, 8, 9, 14, 0, 0, 0, time.UTC)
	_, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run-a", "validation", now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	identity := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	if _, err := CleanupStale(context.Background(), b, identity, 2*time.Hour, now); err == nil {
		t.Fatal("young lock was cleared")
	}
	if _, err := CleanupStale(context.Background(), b, identity, 30*time.Minute, now); err != nil {
		t.Fatal(err)
	}
	if b.state.Annotation != "original" {
		t.Fatalf("annotation = %q", b.state.Annotation)
	}
}

func TestAcquireRejectsReservedDelimiterAndOversize(t *testing.T) {
	for _, annotation := range []string{Delimiter + "bad", string(make([]byte, MaxOriginalBytes+1))} {
		b := backend()
		b.state.Annotation = annotation
		if _, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now()); err == nil {
			t.Fatal("unsafe annotation accepted")
		}
	}
}

func TestReleaseFailureRetainsOwnedAnnotation(t *testing.T) {
	b := backend()
	lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.failRelease = true
	if _, err := Release(context.Background(), b, "vm-101", lease); err == nil {
		t.Fatal("release failure accepted")
	}
	if b.state.Annotation != lease.OwnedAnnotation {
		t.Fatal("failed release changed annotation")
	}
}

func TestReleaseErrorAfterApplyReconcilesExactRestoration(t *testing.T) {
	b := backend()
	b.state.Annotation = "operator notes\nwith exact bytes"
	lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	b.cancelOnCAS = cancel
	b.releaseErrorAfterApply = true
	restored, err := Release(ctx, b, "vm-101", lease)
	if err != nil || restored.Annotation != lease.OriginalAnnotation || restored.ChangeVersion == "" || restored.ChangeVersion == lease.OriginalChangeVersion || restored.ChangeVersion == lease.ChangeVersion {
		t.Fatalf("restored=%+v err=%v", restored, err)
	}
}

func TestReleaseSuccessWithExpiredReadbackReconcilesExactRestoration(t *testing.T) {
	b := backend()
	lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.expireImmediateReadAfterCAS = true
	casCalls := b.casCalls
	restored, err := Release(context.Background(), b, "vm-101", lease)
	if err != nil || restored.Annotation != lease.OriginalAnnotation || b.casCalls != casCalls+1 {
		t.Fatalf("restored=%+v CAS calls=%d err=%v", restored, b.casCalls-casCalls, err)
	}
}

func TestReleaseCanceledInitialReadUsesFreshOwnershipProof(t *testing.T) {
	b := backend()
	lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	casCalls := b.casCalls
	restored, err := Release(ctx, b, "vm-101", lease)
	if err != nil || restored.Annotation != lease.OriginalAnnotation || b.casCalls != casCalls+1 {
		t.Fatalf("restored=%+v CAS calls=%d err=%v", restored, b.casCalls-casCalls, err)
	}
}

func TestReleaseCanceledInitialReadNeverMutatesWithoutExactFreshOwnership(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*memoryBackend)
	}{
		{"read failure", func(b *memoryBackend) { b.failNextRead = true }},
		{"annotation mismatch", func(b *memoryBackend) { b.state.Annotation = "foreign" }},
		{"identity mismatch", func(b *memoryBackend) { b.state.Name = "foreign" }},
		{"version mismatch", func(b *memoryBackend) { b.state.ChangeVersion += "m" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := backend()
			lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			test.configure(b)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			casCalls := b.casCalls
			if _, err := Release(ctx, b, "vm-101", lease); err == nil || b.casCalls != casCalls {
				t.Fatalf("CAS calls=%d err=%v", b.casCalls-casCalls, err)
			}
		})
	}
}

func TestReleaseErrorAfterApplyRequiresExactProof(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*memoryBackend)
	}{
		{"read failure", func(b *memoryBackend) { b.reconciliationReadError = true }},
		{"annotation mismatch", func(b *memoryBackend) { b.reconciliationAnnotation = true }},
		{"unchanged version", func(b *memoryBackend) { b.reconciliationUnchanged = true }},
		{"empty version", func(b *memoryBackend) { b.reconciliationEmptyVersion = true }},
		{"identity mismatch", func(b *memoryBackend) { b.reconciliationIdentity = true }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := backend()
			lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			b.releaseErrorAfterApply = true
			test.configure(b)
			if _, err := Release(context.Background(), b, "vm-101", lease); err == nil {
				t.Fatal("unconfirmed restoration was accepted")
			}
		})
	}
}

func TestReleaseSuccessReadbackFailureRequiresExactProof(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*memoryBackend)
	}{
		{"read failure", func(b *memoryBackend) { b.reconciliationReadError = true }},
		{"annotation mismatch", func(b *memoryBackend) { b.reconciliationAnnotation = true }},
		{"unchanged version", func(b *memoryBackend) { b.reconciliationUnchanged = true }},
		{"empty version", func(b *memoryBackend) { b.reconciliationEmptyVersion = true }},
		{"identity mismatch", func(b *memoryBackend) { b.reconciliationIdentity = true }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := backend()
			lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			b.expireImmediateReadAfterCAS = true
			test.configure(b)
			if _, err := Release(context.Background(), b, "vm-101", lease); err == nil {
				t.Fatal("unconfirmed restoration was accepted")
			}
		})
	}
}

func TestReleaseConcurrentAccessIsNotReconciled(t *testing.T) {
	b := backend()
	lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.forceContended = true
	readsBefore := b.readCalls
	if _, err := Release(context.Background(), b, "vm-101", lease); !errors.Is(err, ErrContended) || b.readCalls != readsBefore+1 {
		t.Fatalf("reads=%d err=%v", b.readCalls, err)
	}
}

func TestCleanupStaleErrorAfterApplyReconcilesExactOriginalBytes(t *testing.T) {
	b := backend()
	b.state.Annotation = "operator notes\nwith exact bytes"
	now := time.Date(2026, 8, 9, 14, 0, 0, 0, time.UTC)
	if _, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	b.releaseErrorAfterApply = true
	identity := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	restored, err := CleanupStale(context.Background(), b, identity, 30*time.Minute, now)
	if err != nil || restored.Annotation != "operator notes\nwith exact bytes" {
		t.Fatalf("restored=%+v err=%v", restored, err)
	}
}

func TestCleanupStaleSuccessWithExpiredReadbackReconcilesExactOriginalBytes(t *testing.T) {
	b := backend()
	b.state.Annotation = "operator notes\nwith exact bytes"
	now := time.Date(2026, 8, 9, 14, 0, 0, 0, time.UTC)
	if _, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	b.expireImmediateReadAfterCAS = true
	casCalls := b.casCalls
	identity := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	restored, err := CleanupStale(context.Background(), b, identity, 30*time.Minute, now)
	if err != nil || restored.Annotation != "operator notes\nwith exact bytes" || b.casCalls != casCalls+1 {
		t.Fatalf("restored=%+v CAS calls=%d err=%v", restored, b.casCalls-casCalls, err)
	}
}

func TestPreflightCASHasOneWinnerAndRestoresExactAnnotation(t *testing.T) {
	b := backend()
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", &memoryWAL{})
	if err != nil {
		t.Fatal(err)
	}
	if result.Winner != "preflight-a" && result.Winner != "preflight-b" {
		t.Fatalf("winner=%q", result.Winner)
	}
	if b.state.Annotation != "original" || result.OriginalAnnotation != "original" || result.RestoredChangeVersion == result.OriginalChangeVersion {
		t.Fatalf("result=%+v state=%+v", result, b.state)
	}
}

func TestPreflightCASResolvesAfterReconciledRestoration(t *testing.T) {
	b := backend()
	b.releaseErrorAfterApply = true
	store := &memoryWAL{}
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
	if err != nil || b.state.Annotation != "original" || result.RestoredChangeVersion == "" || store.record.State != WALResolved {
		t.Fatalf("result=%+v WAL=%+v state=%+v err=%v", result, store.record, b.state, err)
	}
}

func TestPreflightRestoresAfterPrimaryContextIsExhausted(t *testing.T) {
	b := backend()
	ctx, cancel := context.WithCancel(context.Background())
	b.cancelOnCAS = cancel
	store := &memoryWAL{}
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(ctx, b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
	if err != nil || ctx.Err() == nil || b.casCalls != 3 || b.state.Annotation != "original" || result.RestoredChangeVersion == "" || store.record.State != WALResolved {
		t.Fatalf("result=%+v WAL=%+v state=%+v CAS calls=%d err=%v", result, store.record, b.state, b.casCalls, err)
	}
}

func TestPreflightUncertainPathResolvesAfterReconciledRestoration(t *testing.T) {
	b := backend()
	b.acquisitionReadbackFailure = true
	b.releaseErrorAfterApply = true
	store := &memoryWAL{}
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
	if err == nil || b.state.Annotation != "original" || result.RestoredChangeVersion == "" || store.record.State != WALResolved {
		t.Fatalf("result=%+v WAL=%+v state=%+v err=%v", result, store.record, b.state, err)
	}
}

func TestPreflightResolvedPersistenceFailureRequiresRecovery(t *testing.T) {
	b := backend()
	b.releaseErrorAfterApply = true
	store := &memoryWAL{failUpdateAt: 2}
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
	if err == nil || b.state.Annotation != "original" || result.RestoredChangeVersion == "" || store.record.State != WALAcquired {
		t.Fatalf("result=%+v WAL=%+v state=%+v err=%v", result, store.record, b.state, err)
	}
}

func TestPreflightCASRestoreFailureReturnsReconcileState(t *testing.T) {
	b := backend()
	b.failRelease = true
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", &memoryWAL{})
	if err == nil || result.Winner == "" || result.OriginalChangeVersion == "" || len(result.FirstAnnotationSHA256) != 64 || len(result.SecondAnnotationSHA256) != 64 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

func TestCommitErrorAfterApplyReconcilesExactOwnership(t *testing.T) {
	for _, expiredMutationContext := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired-context-%t", expiredMutationContext), func(t *testing.T) {
			b := backend()
			lease, intent := preparedCommit(t, b)
			b.acquireErrorAfterApply = true
			ctx := context.Background()
			if expiredMutationContext {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			outcome, err := Commit(ctx, b, lease, intent)
			if err != nil || outcome.State != WALAcquired || outcome.Lease.ChangeVersion == "" || outcome.Lease.ChangeVersion == lease.OriginalChangeVersion {
				t.Fatalf("outcome=%+v err=%v", outcome, err)
			}
		})
	}
}

func TestCommitSuccessWithExpiredReadbackReconcilesExactOwnership(t *testing.T) {
	b := backend()
	lease, intent := preparedCommit(t, b)
	b.expireImmediateReadAfterCAS = true
	outcome, err := Commit(context.Background(), b, lease, intent)
	if err != nil || outcome.State != WALAcquired || outcome.Lease.ChangeVersion == "" || outcome.Lease.ChangeVersion == lease.OriginalChangeVersion || b.casCalls != 1 {
		t.Fatalf("outcome=%+v CAS calls=%d err=%v", outcome, b.casCalls, err)
	}
}

func TestCommitErrorAfterApplyRetainsUncertaintyWithoutExactProof(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*memoryBackend)
	}{
		{"read failure", func(b *memoryBackend) { b.reconciliationReadError = true }},
		{"annotation mismatch", func(b *memoryBackend) { b.reconciliationAnnotation = true }},
		{"unchanged version", func(b *memoryBackend) { b.reconciliationUnchanged = true }},
		{"empty version", func(b *memoryBackend) { b.reconciliationEmptyVersion = true }},
		{"identity mismatch", func(b *memoryBackend) { b.reconciliationIdentity = true }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := backend()
			lease, intent := preparedCommit(t, b)
			b.acquireErrorAfterApply = true
			test.configure(b)
			outcome, err := Commit(context.Background(), b, lease, intent)
			if err == nil || outcome.State != WALUncertain || outcome.Lease != lease {
				t.Fatalf("outcome=%+v err=%v", outcome, err)
			}
		})
	}
}

func TestCommitSuccessReadbackFailureRetainsUncertaintyWithoutExactProof(t *testing.T) {
	tests := []struct {
		name      string
		configure func(*memoryBackend)
	}{
		{"read failure", func(b *memoryBackend) { b.reconciliationReadError = true }},
		{"annotation mismatch", func(b *memoryBackend) { b.reconciliationAnnotation = true }},
		{"unchanged version", func(b *memoryBackend) { b.reconciliationUnchanged = true }},
		{"empty version", func(b *memoryBackend) { b.reconciliationEmptyVersion = true }},
		{"identity mismatch", func(b *memoryBackend) { b.reconciliationIdentity = true }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			b := backend()
			lease, intent := preparedCommit(t, b)
			b.expireImmediateReadAfterCAS = true
			test.configure(b)
			outcome, err := Commit(context.Background(), b, lease, intent)
			if err == nil || outcome.State != WALUncertain || outcome.Lease != lease || b.casCalls != 1 {
				t.Fatalf("outcome=%+v CAS calls=%d err=%v", outcome, b.casCalls, err)
			}
		})
	}
}

func TestCommitConcurrentAccessIsNotReconciled(t *testing.T) {
	b := backend()
	lease, intent := preparedCommit(t, b)
	b.forceContended = true
	readsBefore := b.readCalls
	outcome, err := Commit(context.Background(), b, lease, intent)
	if !errors.Is(err, ErrContended) || outcome.State != WALFailed || b.readCalls != readsBefore {
		t.Fatalf("outcome=%+v reads=%d err=%v", outcome, b.readCalls, err)
	}
}

func TestCommitRejectsMissingIntentHandleWithoutCAS(t *testing.T) {
	b := backend()
	lease, err := Prepare(context.Background(), b, "vm-101", "run", "validation", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Commit(context.Background(), b, lease, IntentHandle{}); err == nil || b.casCalls != 0 {
		t.Fatalf("CAS calls=%d err=%v", b.casCalls, err)
	}
}

func TestPreflightWALCreateFailureMakesNoCASCalls(t *testing.T) {
	b := backend()
	store := &memoryWAL{failCreate: true}
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	_, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
	if err == nil || b.casCalls != 0 {
		t.Fatalf("CAS calls=%d err=%v", b.casCalls, err)
	}
}

func TestPreflightWALUpdateFailureRestoresAndMarksResolved(t *testing.T) {
	b := backend()
	store := &memoryWAL{failUpdates: 1}
	expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
	result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
	if err == nil || b.state.Annotation != "original" || result.RestoredChangeVersion == "" || store.record.State != WALResolved {
		t.Fatalf("result=%+v WAL=%+v state=%+v err=%v", result, store.record, b.state, err)
	}
}

func TestReleaseRejectsFinalIdentityAndVersionMismatches(t *testing.T) {
	for _, configure := range []func(*memoryBackend){
		func(b *memoryBackend) { b.badRestoreIdentity = true },
		func(b *memoryBackend) { b.badRestoreVersion = true },
	} {
		b := backend()
		lease, err := acquireWithMemoryWAL(context.Background(), b, "vm-101", "run", "validation", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		configure(b)
		if _, err := Release(context.Background(), b, "vm-101", lease); err == nil {
			t.Fatal("invalid restoration was accepted")
		}
	}
}

func TestPreflightRejectsFinalIdentityAndVersionMismatches(t *testing.T) {
	for _, configure := range []func(*memoryBackend){
		func(b *memoryBackend) { b.badRestoreIdentity = true },
		func(b *memoryBackend) { b.badRestoreVersion = true },
	} {
		b := backend()
		configure(b)
		store := &memoryWAL{}
		expected := Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}
		result, err := preflightCAS(context.Background(), b, expected, "preflight", time.Now(), "0123456789abcdef0123456789abcdef", "20260809T235959Z", store)
		if err == nil || result.RestoredChangeVersion != "" || store.record.State != WALUncertain {
			t.Fatalf("result=%+v WAL=%+v err=%v", result, store.record, err)
		}
	}
}
