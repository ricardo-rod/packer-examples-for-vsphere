package vmlock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
)

const (
	ReservedKeyV3       = "guestinfo.packer.validation.lock.v3"
	PrimitiveV3         = "dedicated-lock-vm-extra-config-v3"
	MaxLockValueV3Bytes = 1024
)

var ErrLockVMContendedV3 = errors.New("lock VM configuration changed concurrently")
var ErrLockVMRecoveryRequiredV3 = errors.New("lock VM recovery required")

type LockVMRecoveryRequiredErrorV3 struct {
	OperationOutcome       string
	ProviderRecovery       string
	WALPersistenceFailures []string
}

func (e *LockVMRecoveryRequiredErrorV3) Error() string {
	persistence := "none"
	if len(e.WALPersistenceFailures) != 0 {
		persistence = strings.Join(e.WALPersistenceFailures, ",")
	}
	return fmt.Sprintf("lock VM recovery required (operation=%s, provider_recovery=%s, wal_persistence=%s)", e.OperationOutcome, e.ProviderRecovery, persistence)
}

func (e *LockVMRecoveryRequiredErrorV3) Is(target error) bool {
	return target == ErrLockVMRecoveryRequiredV3
}

type ExtraConfigEntryV3 struct {
	Key   string
	Value string
}

type LockVMStateV3 struct {
	Authority     Identity
	ChangeVersion string
	ExtraConfig   []ExtraConfigEntryV3
}

type LockVMBackendV3 interface {
	ReadLockAuthorityV3(context.Context, string) (LockVMStateV3, error)
	ReadTargetCandidateV3(context.Context, string) (Identity, error)
	CASLockExtraConfigV3(context.Context, string, string, string) error
}

type LockOwnerValueV3 struct {
	Actor                string `json:"actor"`
	AuthorityMoref       string `json:"authority_moref"`
	CandidateMoref       string `json:"candidate_moref"`
	Deadline             string `json:"deadline"`
	OperationID          string `json:"operation_id"`
	Primitive            string `json:"primitive"`
	RunID                string `json:"run_id"`
	SchemaVersion        int    `json:"schema_version"`
	StartedAt            string `json:"started_at"`
	TargetIdentitySHA256 string `json:"target_identity_sha256"`
}

type LockVMLeaseV3 struct {
	Name                  string
	Authority             Identity
	Target                Identity
	Value                 string
	OriginalChangeVersion string
	ChangeVersion         string
}

type LockVMBindingV3 struct {
	Authority              Identity `json:"lock_identity"`
	Target                 Identity `json:"candidate_identity"`
	OperationID            string   `json:"operation_id"`
	OwnerValueSHA256       string   `json:"owner_value_sha256"`
	AcquisitionProofSHA256 string   `json:"acquisition_proof_sha256"`
}

type LockVMStatusV3 struct {
	State                  string   `json:"state"`
	Authority              Identity `json:"lock_identity"`
	Target                 Identity `json:"candidate_identity"`
	OperationID            string   `json:"operation_id"`
	AcquiredChangeVersion  string   `json:"acquired_change_version,omitempty"`
	RestoredChangeVersion  string   `json:"restored_change_version,omitempty"`
	OwnerValueSHA256       string   `json:"owner_value_sha256,omitempty"`
	AcquisitionProofSHA256 string   `json:"acquisition_proof_sha256,omitempty"`
	ReservedKeyCount       int      `json:"reserved_key_count"`
}

type LockVMPreflightResultV3 struct {
	Authority             Identity `json:"lock_identity"`
	Target                Identity `json:"candidate_identity"`
	OriginalChangeVersion string   `json:"original_change_version"`
	AcquiredChangeVersion string   `json:"acquired_change_version"`
	RestoredChangeVersion string   `json:"restored_change_version"`
	Winner                string   `json:"winner"`
}

type lockVMCommitResultV3 struct {
	lease LockVMLeaseV3
	err   error
}

func PrepareLockVMPreflightV3(ctx context.Context, backend LockVMBackendV3, authority, target Identity, operationID, runID, actor string, started time.Time, deadline string) ([2]LockVMLeaseV3, error) {
	var leases [2]LockVMLeaseV3
	state, err := backend.ReadLockAuthorityV3(ctx, authority.Moref)
	if err != nil {
		return leases, fmt.Errorf("read lock authority: %w", err)
	}
	if state.Authority != authority || validateIdentity(State{Moref: state.Authority.Moref, Name: state.Authority.Name, BIOSUUID: state.Authority.BIOSUUID, InstanceUUID: state.Authority.InstanceUUID, ChangeVersion: state.ChangeVersion}) != nil {
		return leases, fmt.Errorf("lock authority identity mismatch")
	}
	observedTarget, err := backend.ReadTargetCandidateV3(ctx, target.Moref)
	if err != nil {
		return leases, fmt.Errorf("read target candidate: %w", err)
	}
	if observedTarget != target || authority.Moref == target.Moref || !validIdentityV3(target) {
		return leases, fmt.Errorf("target candidate identity mismatch")
	}
	if err := requireLockKeyAbsentV3(state.ExtraConfig); err != nil {
		return leases, err
	}
	startText := started.UTC().Format("20060102T150405Z")
	startParsed, startErr := time.Parse("20060102T150405Z", startText)
	deadlineParsed, deadlineErr := time.Parse("20060102T150405Z", deadline)
	if !validOperationID(operationID) || !validRunID(runID) || !validActor(actor) || len(actor) > 29 || started.IsZero() || startErr != nil || deadlineErr != nil || !deadlineParsed.After(startParsed) || deadlineParsed.Sub(startParsed) > 45*time.Second {
		return leases, fmt.Errorf("lock VM preflight record is invalid")
	}
	targetPayload, err := canonicaljson.Marshal(target)
	if err != nil {
		return leases, fmt.Errorf("canonicalize target identity: %w", err)
	}
	targetDigest := sha256.Sum256(targetPayload)
	for index, suffix := range []string{"a", "b"} {
		name := "preflight-" + suffix
		record := LockOwnerValueV3{Actor: actor + "-" + suffix, AuthorityMoref: authority.Moref, CandidateMoref: target.Moref, Deadline: deadline, OperationID: operationID, Primitive: PrimitiveV3, RunID: runID, SchemaVersion: 3, StartedAt: startText, TargetIdentitySHA256: hex.EncodeToString(targetDigest[:])}
		payload, marshalErr := canonicaljson.Marshal(record)
		if marshalErr != nil {
			return leases, marshalErr
		}
		value := strings.TrimSuffix(string(payload), "\n")
		if validateLockOwnerValueV3(value, authority, target) != nil {
			return leases, fmt.Errorf("lock VM owner value is invalid")
		}
		leases[index] = LockVMLeaseV3{Name: name, Authority: authority, Target: target, Value: value, OriginalChangeVersion: state.ChangeVersion}
	}
	return leases, nil
}

func PrepareLockVMAcquireV3(ctx context.Context, backend LockVMBackendV3, authority, target Identity, operationID, runID, actor string, started time.Time, deadline string) (LockVMLeaseV3, error) {
	state, err := backend.ReadLockAuthorityV3(ctx, authority.Moref)
	if err != nil {
		return LockVMLeaseV3{}, fmt.Errorf("read lock authority: %w", err)
	}
	observedTarget, targetErr := backend.ReadTargetCandidateV3(ctx, target.Moref)
	startText := started.UTC().Format("20060102T150405Z")
	startParsed, startErr := time.Parse("20060102T150405Z", startText)
	deadlineParsed, deadlineErr := time.Parse("20060102T150405Z", deadline)
	if state.Authority != authority || validateIdentity(State{Moref: state.Authority.Moref, Name: state.Authority.Name, BIOSUUID: state.Authority.BIOSUUID, InstanceUUID: state.Authority.InstanceUUID, ChangeVersion: state.ChangeVersion}) != nil || targetErr != nil || observedTarget != target || authority.Moref == target.Moref || !validIdentityV3(target) {
		return LockVMLeaseV3{}, fmt.Errorf("lock authority or target identity mismatch")
	}
	if err := requireLockKeyAbsentV3(state.ExtraConfig); err != nil {
		return LockVMLeaseV3{}, err
	}
	if !validOperationID(operationID) || !validRunID(runID) || !validActor(actor) || started.IsZero() || startErr != nil || deadlineErr != nil || !deadlineParsed.After(startParsed) || deadlineParsed.Sub(startParsed) > 45*time.Second {
		return LockVMLeaseV3{}, fmt.Errorf("lock VM acquisition record is invalid")
	}
	targetPayload, err := canonicaljson.Marshal(target)
	if err != nil {
		return LockVMLeaseV3{}, fmt.Errorf("canonicalize target identity: %w", err)
	}
	targetDigest := sha256.Sum256(targetPayload)
	record := LockOwnerValueV3{Actor: actor, AuthorityMoref: authority.Moref, CandidateMoref: target.Moref, Deadline: deadline, OperationID: operationID, Primitive: PrimitiveV3, RunID: runID, SchemaVersion: 3, StartedAt: startText, TargetIdentitySHA256: hex.EncodeToString(targetDigest[:])}
	payload, err := canonicaljson.Marshal(record)
	if err != nil {
		return LockVMLeaseV3{}, err
	}
	value := strings.TrimSuffix(string(payload), "\n")
	if validateLockOwnerValueV3(value, authority, target) != nil {
		return LockVMLeaseV3{}, fmt.Errorf("lock VM owner value is invalid")
	}
	return LockVMLeaseV3{Name: "owner", Authority: authority, Target: target, Value: value, OriginalChangeVersion: state.ChangeVersion}, nil
}

func AcquireLockVMV3(ctx context.Context, backend LockVMBackendV3, authority, target Identity, operationID, runID, actor string, started time.Time, deadline string, store LockVMWALStoreV3Full) (LockVMStatusV3, error) {
	lease, err := PrepareLockVMAcquireV3(ctx, backend, authority, target, operationID, runID, actor, started, deadline)
	if err != nil {
		return LockVMStatusV3{}, err
	}
	wal := NewLockVMAcquireWALV3(operationID, runID, started.UTC().Format("20060102T150405Z"), deadline, lease)
	if err := store.CreateV3(wal); err != nil {
		return LockVMStatusV3{}, fmt.Errorf("publish lock VM acquisition WAL intent: %w", err)
	}
	hardDeadline, _ := time.Parse("20060102T150405Z", deadline)
	lease, commitErr := commitLockVMV3(ctx, backend, lease, hardDeadline)
	if commitErr != nil {
		if errors.Is(commitErr, ErrLockVMContendedV3) {
			wal.State, wal.Failure = WALFailed, "lock VM acquisition contended"
		} else {
			wal.State, wal.Failure = WALUncertain, "lock VM acquisition outcome is uncertain"
		}
		if updateErr := store.UpdateV3(wal); updateErr != nil {
			return statusFromLockVMWALV3(wal, -1), lockVMRecoveryRequiredV3("acquisition-failed", "not-attempted", []string{wal.State})
		}
		return statusFromLockVMWALV3(wal, 0), commitErr
	}
	wal.State, wal.Winner, wal.AcquiredChangeVersion = WALAcquired, lease.Name, lease.ChangeVersion
	setLockVMAcquisitionProofV3(&wal, lease)
	if err := store.UpdateV3(wal); err != nil {
		restored, restoreErr := restoreLockVMV3(ctx, backend, lease, hardDeadline)
		if restoreErr != nil {
			return statusFromLockVMWALV3(wal, 1), lockVMRecoveryRequiredV3("acquired", "failed", []string{WALAcquired})
		}
		setLockVMResolvedV3(&wal, lease, restored)
		failures := []string{WALAcquired}
		if updateErr := store.UpdateV3(wal); updateErr != nil {
			failures = append(failures, WALResolved)
		}
		return statusFromLockVMWALV3(wal, 0), lockVMRecoveryRequiredV3("acquired", "restored", failures)
	}
	return statusFromLockVMWALV3(wal, 1), nil
}

func VerifyOwnedLockVMV3(ctx context.Context, backend LockVMBackendV3, store LockVMWALStoreV3Full, binding LockVMBindingV3) (LockVMStatusV3, error) {
	wal, lease, err := loadOwnedLockVMV3(store, binding)
	if err != nil {
		return LockVMStatusV3{}, err
	}
	state, err := backend.ReadLockAuthorityV3(ctx, wal.Authority.Moref)
	if err != nil || !confirmsLockVMAcquisitionV3(state, lease) {
		return statusFromLockVMWALV3(wal, -1), fmt.Errorf("lock VM ownership is not exact")
	}
	target, targetErr := backend.ReadTargetCandidateV3(ctx, wal.Target.Moref)
	if targetErr != nil || target != wal.Target {
		return statusFromLockVMWALV3(wal, 1), fmt.Errorf("lock VM target identity changed")
	}
	return statusFromLockVMWALV3(wal, 1), nil
}

func ReleaseOwnedLockVMV3(ctx context.Context, backend LockVMBackendV3, store LockVMWALStoreV3Full, binding LockVMBindingV3, hardDeadline time.Time) (LockVMStatusV3, error) {
	wal, lease, err := loadOwnedLockVMV3(store, binding)
	if err != nil {
		return LockVMStatusV3{}, err
	}
	current, readErr := backend.ReadLockAuthorityV3(ctx, wal.Authority.Moref)
	target, targetErr := backend.ReadTargetCandidateV3(ctx, wal.Target.Moref)
	if readErr != nil || targetErr != nil || current.Authority != wal.Authority || target != wal.Target {
		return statusFromLockVMWALV3(wal, -1), fmt.Errorf("lock VM release identity readback failed")
	}
	keyCount := countLockKeyV3(current.ExtraConfig)
	if keyCount == 0 {
		if current.ChangeVersion == "" || current.ChangeVersion == wal.OriginalChangeVersion || current.ChangeVersion == wal.AcquiredChangeVersion {
			return statusFromLockVMWALV3(wal, 0), fmt.Errorf("lock VM absent-key release version is not exact")
		}
		setLockVMResolvedV3(&wal, lease, current)
		if err := store.UpdateV3(wal); err != nil {
			return statusFromLockVMWALV3(wal, 0), lockVMRecoveryRequiredV3("released", "restored", []string{WALResolved})
		}
		return statusFromLockVMWALV3(wal, 0), nil
	}
	if keyCount != 1 || !confirmsLockVMAcquisitionV3(current, lease) {
		return statusFromLockVMWALV3(wal, keyCount), fmt.Errorf("lock VM release ownership is not exact")
	}
	restored, err := restoreLockVMV3(ctx, backend, lease, hardDeadline)
	if err != nil {
		wal.State, wal.Failure = WALUncertain, "lock VM release outcome is uncertain"
		if updateErr := store.UpdateV3(wal); updateErr != nil {
			return statusFromLockVMWALV3(wal, -1), lockVMRecoveryRequiredV3("release-failed", "failed", []string{WALUncertain})
		}
		return statusFromLockVMWALV3(wal, -1), err
	}
	setLockVMResolvedV3(&wal, lease, restored)
	if err := store.UpdateV3(wal); err != nil {
		return statusFromLockVMWALV3(wal, 0), lockVMRecoveryRequiredV3("released", "restored", []string{WALResolved})
	}
	return statusFromLockVMWALV3(wal, 0), nil
}

func StatusLockVMV3(ctx context.Context, backend LockVMBackendV3, store LockVMWALStoreV3Full, authority, target Identity, operationID string) (LockVMStatusV3, error) {
	wal, err := store.LoadV3()
	if err != nil || wal.Authority != authority || wal.Target != target || wal.OperationID != operationID {
		return LockVMStatusV3{}, fmt.Errorf("lock VM WAL binding is invalid")
	}
	state, err := backend.ReadLockAuthorityV3(ctx, authority.Moref)
	if err != nil || state.Authority != authority {
		return LockVMStatusV3{}, fmt.Errorf("lock VM authority status failed")
	}
	observedTarget, targetErr := backend.ReadTargetCandidateV3(ctx, target.Moref)
	if targetErr != nil || observedTarget != target {
		return LockVMStatusV3{}, fmt.Errorf("lock VM target status failed")
	}
	return statusFromLockVMWALV3(wal, countLockKeyV3(state.ExtraConfig)), nil
}

func RecoverStaleLockVMV3(ctx context.Context, backend LockVMBackendV3, store LockVMWALStoreV3Full, binding LockVMBindingV3, minimumAge time.Duration, now, hardDeadline time.Time) (LockVMStatusV3, error) {
	if minimumAge < 5*time.Minute || minimumAge > 7*24*time.Hour {
		return LockVMStatusV3{}, fmt.Errorf("stale lock age threshold is invalid")
	}
	wal, _, err := loadOwnedLockVMV3(store, binding)
	if err != nil {
		return LockVMStatusV3{}, err
	}
	started, _ := time.Parse("20060102T150405Z", wal.StartedAt)
	if now.UTC().Before(started) || now.UTC().Sub(started) < minimumAge {
		return LockVMStatusV3{}, fmt.Errorf("lock VM acquisition is not old enough for recovery")
	}
	return ReleaseOwnedLockVMV3(ctx, backend, store, binding, hardDeadline)
}

func loadOwnedLockVMV3(store LockVMWALStoreV3Full, binding LockVMBindingV3) (LockVMWALV3, LockVMLeaseV3, error) {
	wal, err := store.LoadV3()
	if err != nil || wal.Kind != LockVMAcquireWALKindV3 || (wal.State != WALAcquired && wal.State != WALUncertain) || wal.Winner != "owner" || wal.Authority != binding.Authority || wal.Target != binding.Target || wal.OperationID != binding.OperationID || wal.OwnerValueSHA256 != binding.OwnerValueSHA256 || wal.AcquisitionProofSHA256 != binding.AcquisitionProofSHA256 {
		return LockVMWALV3{}, LockVMLeaseV3{}, fmt.Errorf("exact acquired lock VM WAL is required")
	}
	intent := wal.Intents[0]
	lease := LockVMLeaseV3{Name: "owner", Authority: wal.Authority, Target: wal.Target, Value: intent.Value, OriginalChangeVersion: wal.OriginalChangeVersion, ChangeVersion: wal.AcquiredChangeVersion}
	return wal, lease, nil
}

func statusFromLockVMWALV3(wal LockVMWALV3, keyCount int) LockVMStatusV3 {
	return LockVMStatusV3{State: wal.State, Authority: wal.Authority, Target: wal.Target, OperationID: wal.OperationID, AcquiredChangeVersion: wal.AcquiredChangeVersion, RestoredChangeVersion: wal.RestoredChangeVersion, OwnerValueSHA256: wal.OwnerValueSHA256, AcquisitionProofSHA256: wal.AcquisitionProofSHA256, ReservedKeyCount: keyCount}
}

func RunLockVMPreflightV3(ctx context.Context, backend LockVMBackendV3, authority, target Identity, operationID, runID, actor string, started time.Time, deadline string, store LockVMWALStoreV3) (LockVMPreflightResultV3, error) {
	leases, err := PrepareLockVMPreflightV3(ctx, backend, authority, target, operationID, runID, actor, started, deadline)
	if err != nil {
		return LockVMPreflightResultV3{}, err
	}
	hardDeadline, _ := time.Parse("20060102T150405Z", deadline)
	result := LockVMPreflightResultV3{Authority: authority, Target: target, OriginalChangeVersion: leases[0].OriginalChangeVersion}
	wal := NewLockVMWALV3(operationID, runID, started.UTC().Format("20060102T150405Z"), deadline, leases)
	if err := store.CreateV3(wal); err != nil {
		return result, fmt.Errorf("publish lock VM preflight WAL intent: %w", err)
	}
	results := make(chan lockVMCommitResultV3, 2)
	for _, lease := range leases {
		go func(candidate LockVMLeaseV3) {
			committed, commitErr := commitLockVMV3(ctx, backend, candidate, hardDeadline)
			results <- lockVMCommitResultV3{lease: committed, err: commitErr}
		}(lease)
	}
	first, second := <-results, <-results
	winner, _, exact := selectLockVMWinnerV3(first, second)
	if !exact {
		var persistenceFailures []string
		wal.State, wal.Failure = WALUncertain, "lock VM CAS did not produce one success and one ConcurrentAccess"
		if err := store.UpdateV3(wal); err != nil {
			persistenceFailures = append(persistenceFailures, WALUncertain)
		}
		restored, recovered, recoveryErr := recoverAndRestoreLockVMV3(ctx, backend, leases, hardDeadline)
		if recoveryErr == nil {
			result.Winner, result.AcquiredChangeVersion, result.RestoredChangeVersion = recovered.Name, recovered.ChangeVersion, restored.ChangeVersion
			setLockVMResolvedV3(&wal, recovered, restored)
			if err := store.UpdateV3(wal); err != nil {
				persistenceFailures = append(persistenceFailures, WALResolved)
			}
			return result, lockVMRecoveryRequiredV3("cas-outcome-uncertain", "restored", persistenceFailures)
		}
		return result, lockVMRecoveryRequiredV3("cas-outcome-uncertain", "failed", persistenceFailures)
	}
	result.Winner, result.AcquiredChangeVersion = winner.lease.Name, winner.lease.ChangeVersion
	wal.State, wal.Winner, wal.AcquiredChangeVersion = WALAcquired, result.Winner, result.AcquiredChangeVersion
	setLockVMAcquisitionProofV3(&wal, winner.lease)
	if err := store.UpdateV3(wal); err != nil {
		persistenceFailures := []string{WALAcquired}
		restored, restoreErr := restoreLockVMV3(ctx, backend, winner.lease, hardDeadline)
		if restoreErr == nil {
			result.RestoredChangeVersion = restored.ChangeVersion
			setLockVMResolvedV3(&wal, winner.lease, restored)
			if updateErr := store.UpdateV3(wal); updateErr != nil {
				persistenceFailures = append(persistenceFailures, WALResolved)
			}
			return result, lockVMRecoveryRequiredV3("acquired", "restored", persistenceFailures)
		}
		wal.State, wal.Failure = WALUncertain, "lock VM preflight persistence and restoration failed"
		if updateErr := store.UpdateV3(wal); updateErr != nil {
			persistenceFailures = append(persistenceFailures, WALUncertain)
		}
		return result, lockVMRecoveryRequiredV3("acquired", "failed", persistenceFailures)
	}
	restored, err := restoreLockVMV3(ctx, backend, winner.lease, hardDeadline)
	if err != nil {
		wal.State, wal.Failure = WALUncertain, "lock VM preflight restoration failed"
		var persistenceFailures []string
		if updateErr := store.UpdateV3(wal); updateErr != nil {
			persistenceFailures = append(persistenceFailures, WALUncertain)
		}
		return result, lockVMRecoveryRequiredV3("restoration-failed", "failed", persistenceFailures)
	}
	result.RestoredChangeVersion = restored.ChangeVersion
	setLockVMResolvedV3(&wal, winner.lease, restored)
	if err := store.UpdateV3(wal); err != nil {
		return result, lockVMRecoveryRequiredV3("restored", "restored", []string{WALResolved})
	}
	return result, nil
}

func commitLockVMV3(parent context.Context, backend LockVMBackendV3, lease LockVMLeaseV3, hardDeadline time.Time) (LockVMLeaseV3, error) {
	ctx, cancel := boundedLockVMContextV3(parent, primaryMutationTimeout, hardDeadline, false)
	defer cancel()
	err := backend.CASLockExtraConfigV3(ctx, lease.Authority.Moref, lease.OriginalChangeVersion, lease.Value)
	if errors.Is(err, ErrLockVMContendedV3) {
		return lease, ErrLockVMContendedV3
	}
	var state LockVMStateV3
	var readErr error
	if err != nil {
		state, readErr = reconcileLockVMReadV3(parent, backend, lease.Authority.Moref, hardDeadline)
	} else {
		state, readErr = backend.ReadLockAuthorityV3(ctx, lease.Authority.Moref)
		if readErr != nil {
			state, readErr = reconcileLockVMReadV3(parent, backend, lease.Authority.Moref, hardDeadline)
		}
	}
	if readErr != nil || !confirmsLockVMAcquisitionV3(state, lease) {
		return lease, fmt.Errorf("lock VM CAS outcome is uncertain")
	}
	lease.ChangeVersion = state.ChangeVersion
	return lease, nil
}

func restoreLockVMV3(parent context.Context, backend LockVMBackendV3, lease LockVMLeaseV3, hardDeadline time.Time) (LockVMStateV3, error) {
	ctx, cancel := boundedLockVMContextV3(parent, restorationTimeout, hardDeadline, true)
	defer cancel()
	current, err := backend.ReadLockAuthorityV3(ctx, lease.Authority.Moref)
	if err != nil || !confirmsLockVMAcquisitionV3(current, lease) {
		return LockVMStateV3{}, fmt.Errorf("lock VM restoration ownership is uncertain")
	}
	if target, targetErr := backend.ReadTargetCandidateV3(ctx, lease.Target.Moref); targetErr != nil || target != lease.Target {
		return LockVMStateV3{}, fmt.Errorf("target identity changed before restoration")
	}
	err = backend.CASLockExtraConfigV3(ctx, lease.Authority.Moref, current.ChangeVersion, "")
	if errors.Is(err, ErrLockVMContendedV3) {
		return LockVMStateV3{}, ErrLockVMContendedV3
	}
	var restored LockVMStateV3
	var readErr error
	if err != nil {
		restored, readErr = reconcileLockVMReadV3(parent, backend, lease.Authority.Moref, hardDeadline)
	} else {
		restored, readErr = backend.ReadLockAuthorityV3(ctx, lease.Authority.Moref)
		if readErr != nil {
			restored, readErr = reconcileLockVMReadV3(parent, backend, lease.Authority.Moref, hardDeadline)
		}
	}
	target, targetErr := backend.ReadTargetCandidateV3(ctx, lease.Target.Moref)
	if readErr != nil || targetErr != nil || target != lease.Target || restored.Authority != lease.Authority || restored.ChangeVersion == "" || restored.ChangeVersion == lease.OriginalChangeVersion || restored.ChangeVersion == current.ChangeVersion || countLockKeyV3(restored.ExtraConfig) != 0 {
		return LockVMStateV3{}, fmt.Errorf("lock VM restoration outcome is uncertain")
	}
	return restored, nil
}

func recoverAndRestoreLockVMV3(parent context.Context, backend LockVMBackendV3, leases [2]LockVMLeaseV3, hardDeadline time.Time) (LockVMStateV3, LockVMLeaseV3, error) {
	ctx, cancel := boundedLockVMContextV3(parent, restorationTimeout, hardDeadline, true)
	defer cancel()
	state, err := backend.ReadLockAuthorityV3(ctx, leases[0].Authority.Moref)
	if err != nil {
		return LockVMStateV3{}, LockVMLeaseV3{}, err
	}
	for _, lease := range leases {
		if confirmsLockVMAcquisitionV3(state, lease) {
			lease.ChangeVersion = state.ChangeVersion
			restored, restoreErr := restoreLockVMV3(parent, backend, lease, hardDeadline)
			return restored, lease, restoreErr
		}
	}
	return LockVMStateV3{}, LockVMLeaseV3{}, fmt.Errorf("lock VM preflight ownership cannot be proven")
}

func reconcileLockVMReadV3(parent context.Context, backend LockVMBackendV3, moref string, hardDeadline time.Time) (LockVMStateV3, error) {
	ctx, cancel := boundedLockVMContextV3(parent, reconciliationTimeout, hardDeadline, true)
	defer cancel()
	return backend.ReadLockAuthorityV3(ctx, moref)
}

func boundedLockVMContextV3(parent context.Context, limit time.Duration, hardDeadline time.Time, independent bool) (context.Context, context.CancelFunc) {
	base := parent
	if independent {
		base = context.WithoutCancel(parent)
	}
	deadline := time.Now().Add(limit)
	if hardDeadline.Before(deadline) {
		deadline = hardDeadline
	}
	return context.WithDeadline(base, deadline)
}

func selectLockVMWinnerV3(a, b lockVMCommitResultV3) (lockVMCommitResultV3, lockVMCommitResultV3, bool) {
	if a.err == nil && errors.Is(b.err, ErrLockVMContendedV3) {
		return a, b, true
	}
	if b.err == nil && errors.Is(a.err, ErrLockVMContendedV3) {
		return b, a, true
	}
	return a, b, false
}

func confirmsLockVMAcquisitionV3(state LockVMStateV3, lease LockVMLeaseV3) bool {
	return state.Authority == lease.Authority && state.ChangeVersion != "" && state.ChangeVersion != lease.OriginalChangeVersion && exactLockValueV3(state.ExtraConfig, lease.Value, lease.Authority, lease.Target)
}

func requireLockKeyAbsentV3(entries []ExtraConfigEntryV3) error {
	for _, entry := range entries {
		if entry.Key == "" || strings.ContainsRune(entry.Key, '\x00') {
			return fmt.Errorf("lock VM ExtraConfig is malformed")
		}
		if entry.Key == ReservedKeyV3 {
			return fmt.Errorf("reserved lock VM key is not absent")
		}
	}
	return nil
}

func countLockKeyV3(entries []ExtraConfigEntryV3) int {
	count := 0
	for _, entry := range entries {
		if entry.Key == ReservedKeyV3 {
			count++
		}
	}
	return count
}

func exactLockValueV3(entries []ExtraConfigEntryV3, expected string, authority, target Identity) bool {
	count := 0
	for _, entry := range entries {
		if entry.Key == ReservedKeyV3 {
			count++
			if entry.Value != expected || validateLockOwnerValueV3(entry.Value, authority, target) != nil {
				return false
			}
		}
	}
	return count == 1
}

func validateLockOwnerValueV3(value string, authority, target Identity) error {
	if value == "" || len(value) > MaxLockValueV3Bytes || strings.ContainsAny(value, "\r\n\x00") || !validIdentityV3(authority) || !validIdentityV3(target) {
		return fmt.Errorf("lock VM owner value is invalid")
	}
	var record LockOwnerValueV3
	if canonicaljson.DecodeStrict([]byte(value), MaxLockValueV3Bytes, &record) != nil {
		return fmt.Errorf("lock VM owner value is invalid")
	}
	canonical, err := canonicaljson.Marshal(record)
	targetPayload, targetErr := canonicaljson.Marshal(target)
	targetDigest := sha256.Sum256(targetPayload)
	decodedHash, hashErr := hex.DecodeString(record.TargetIdentitySHA256)
	started, startedErr := time.Parse("20060102T150405Z", record.StartedAt)
	deadline, deadlineErr := time.Parse("20060102T150405Z", record.Deadline)
	if err != nil || targetErr != nil || hashErr != nil || len(decodedHash) != sha256.Size || strings.TrimSuffix(string(canonical), "\n") != value || record.SchemaVersion != 3 || record.Primitive != PrimitiveV3 || record.AuthorityMoref != authority.Moref || record.CandidateMoref != target.Moref || record.TargetIdentitySHA256 != hex.EncodeToString(targetDigest[:]) || !validOperationID(record.OperationID) || !validRunID(record.RunID) || !validActor(record.Actor) || startedErr != nil || deadlineErr != nil || !deadline.After(started) || deadline.Sub(started) > 45*time.Second {
		return fmt.Errorf("lock VM owner value is invalid")
	}
	return nil
}

func validIdentityV3(identity Identity) bool {
	return validMoref(identity.Moref) && identity.Name != "" && identity.BIOSUUID != "" && identity.InstanceUUID != "" && !strings.ContainsAny(identity.Name+identity.BIOSUUID+identity.InstanceUUID, "\r\n\x00")
}

func lockVMRecoveryRequiredV3(operation, providerRecovery string, persistenceFailures []string) error {
	return &LockVMRecoveryRequiredErrorV3{OperationOutcome: operation, ProviderRecovery: providerRecovery, WALPersistenceFailures: append([]string(nil), persistenceFailures...)}
}
