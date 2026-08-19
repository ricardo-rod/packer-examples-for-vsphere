package vmlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
)

const (
	Delimiter              = "\n\n--- PACKER VALIDATION LOCK v1 ---\n"
	MaxOriginalBytes       = 16 * 1024
	MaxLockRecordBytes     = 512
	primaryMutationTimeout = 23 * time.Second
	restorationTimeout     = 10 * time.Second
	reconciliationTimeout  = 5 * time.Second
)

var ErrContended = errors.New("candidate annotation changed concurrently")

type State struct {
	Moref         string `json:"candidate_moref"`
	Name          string `json:"candidate_name"`
	BIOSUUID      string `json:"candidate_bios_uuid"`
	InstanceUUID  string `json:"candidate_instance_uuid"`
	Annotation    string `json:"annotation"`
	ChangeVersion string `json:"change_version"`
}

type Backend interface {
	ReadLockState(context.Context, string) (State, error)
	CASAnnotation(context.Context, string, string, string) error
}

type Record struct {
	Actor          string `json:"actor"`
	CandidateMoref string `json:"candidate_moref"`
	RunID          string `json:"run_id"`
	SchemaVersion  int    `json:"schema_version"`
	StartedAt      string `json:"started_at"`
}

type Lease struct {
	Record                Record   `json:"record"`
	Candidate             Identity `json:"candidate_identity"`
	OriginalAnnotation    string   `json:"original_annotation"`
	OwnedAnnotation       string   `json:"owned_annotation"`
	OriginalChangeVersion string   `json:"original_change_version"`
	ChangeVersion         string   `json:"change_version"`
}

type Identity struct {
	Moref        string `json:"candidate_moref"`
	Name         string `json:"candidate_name"`
	BIOSUUID     string `json:"candidate_bios_uuid"`
	InstanceUUID string `json:"candidate_instance_uuid"`
}

type CommitOutcome struct {
	State string `json:"state"`
	Lease Lease  `json:"lease"`
}

func Prepare(ctx context.Context, backend Backend, moref, runID, actor string, started time.Time) (Lease, error) {
	state, err := backend.ReadLockState(ctx, moref)
	if err != nil {
		return Lease{}, fmt.Errorf("read candidate annotation: %w", err)
	}
	if err := validateIdentity(state); err != nil {
		return Lease{}, err
	}
	if len(state.Annotation) > MaxOriginalBytes {
		return Lease{}, fmt.Errorf("candidate annotation exceeds lock bound")
	}
	if strings.Contains(state.Annotation, Delimiter) {
		return Lease{}, fmt.Errorf("candidate annotation contains a reserved lock record")
	}
	record := Record{Actor: actor, CandidateMoref: moref, RunID: runID, SchemaVersion: 1, StartedAt: started.UTC().Format("20060102T150405Z")}
	payload, err := canonicaljson.Marshal(record)
	if err != nil {
		return Lease{}, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	if len(payload) > MaxLockRecordBytes || !validActor(actor) || !validRunID(runID) {
		return Lease{}, fmt.Errorf("lock record is invalid")
	}
	owned := state.Annotation + Delimiter + string(payload)
	identity := Identity{Moref: state.Moref, Name: state.Name, BIOSUUID: state.BIOSUUID, InstanceUUID: state.InstanceUUID}
	return Lease{Record: record, Candidate: identity, OriginalAnnotation: state.Annotation, OwnedAnnotation: owned, OriginalChangeVersion: state.ChangeVersion}, nil
}

func Commit(ctx context.Context, backend Backend, lease Lease, intent IntentHandle) (CommitOutcome, error) {
	outcome := CommitOutcome{State: WALFailed, Lease: lease}
	moref := lease.Candidate.Moref
	if err := validatePreparedLease(moref, lease); err != nil {
		return outcome, err
	}
	if err := validateIntentForLease(intent, lease); err != nil {
		return outcome, err
	}
	mutationCtx, mutationCancel := context.WithTimeout(ctx, primaryMutationTimeout)
	defer mutationCancel()
	casErr := backend.CASAnnotation(mutationCtx, moref, lease.OriginalChangeVersion, lease.OwnedAnnotation)
	if errors.Is(casErr, ErrContended) {
		return outcome, fmt.Errorf("candidate lock acquisition failed: %w", ErrContended)
	}
	outcome.State = WALUncertain
	var current State
	var err error
	var readbackErr error
	if casErr != nil {
		current, err = reconcileRead(mutationCtx, backend, moref)
		if err != nil {
			return outcome, fmt.Errorf("write candidate annotation lock: %w; reconciliation failed: %v", casErr, err)
		}
	} else {
		current, readbackErr = backend.ReadLockState(mutationCtx, moref)
		if readbackErr != nil {
			current, err = reconcileRead(mutationCtx, backend, moref)
			if err != nil {
				return outcome, fmt.Errorf("lock readback failed: %v; reconciliation failed: %w", readbackErr, err)
			}
		}
	}
	if !confirmsAcquisition(current, lease) {
		if casErr != nil {
			return outcome, fmt.Errorf("write candidate annotation lock: %w; reconciliation did not confirm exact ownership", casErr)
		}
		if readbackErr != nil {
			return outcome, fmt.Errorf("lock readback failed: %v; reconciliation did not confirm exact ownership", readbackErr)
		}
		return outcome, fmt.Errorf("lock readback did not confirm exact ownership")
	}
	outcome.State = WALAcquired
	outcome.Lease.ChangeVersion = current.ChangeVersion
	return outcome, nil
}

type PreflightResult struct {
	Identity               Identity `json:"candidate_identity"`
	OriginalAnnotation     string   `json:"original_annotation"`
	OriginalChangeVersion  string   `json:"original_change_version"`
	RestoredChangeVersion  string   `json:"restored_change_version"`
	Winner                 string   `json:"winner"`
	FirstAnnotationSHA256  string   `json:"first_annotation_sha256"`
	SecondAnnotationSHA256 string   `json:"second_annotation_sha256"`
}

func PreflightCAS(ctx context.Context, backend Backend, expected Identity, runID string, started time.Time, operationID, deadline string, store FileWAL) (PreflightResult, error) {
	return preflightCAS(ctx, backend, expected, runID, started, operationID, deadline, store)
}

func preflightCAS(ctx context.Context, backend Backend, expected Identity, runID string, started time.Time, operationID, deadline string, store walStore) (PreflightResult, error) {
	first, err := Prepare(ctx, backend, expected.Moref, runID+"-a", "preflight-a", started)
	if err != nil {
		return PreflightResult{}, err
	}
	if first.Candidate != expected {
		return PreflightResult{}, fmt.Errorf("preflight candidate identity mismatch")
	}
	second := first
	second.Record.Actor = "preflight-b"
	second.Record.RunID = runID + "-b"
	payload, err := canonicaljson.Marshal(second.Record)
	if err != nil {
		return PreflightResult{}, fmt.Errorf("build second preflight intent: %w", err)
	}
	second.OwnedAnnotation = second.OriginalAnnotation + Delimiter + strings.TrimSuffix(string(payload), "\n")
	firstHash, secondHash := sha256.Sum256([]byte(first.OwnedAnnotation)), sha256.Sum256([]byte(second.OwnedAnnotation))
	result := PreflightResult{Identity: expected, OriginalAnnotation: first.OriginalAnnotation, OriginalChangeVersion: first.OriginalChangeVersion, FirstAnnotationSHA256: hex.EncodeToString(firstHash[:]), SecondAnnotationSHA256: hex.EncodeToString(secondHash[:])}
	wal := NewWAL("preflight", operationID, runID, first.Record.StartedAt, deadline, first, second)
	intent, err := publishIntent(store, wal)
	if err != nil {
		return result, fmt.Errorf("publish preflight WAL intent: %w", err)
	}
	type outcome struct {
		name   string
		commit CommitOutcome
		err    error
	}
	results := make(chan outcome, 2)
	go func() {
		commit, err := Commit(ctx, backend, first, intent)
		results <- outcome{"preflight-a", commit, err}
	}()
	go func() {
		commit, err := Commit(ctx, backend, second, intent)
		results <- outcome{"preflight-b", commit, err}
	}()
	a, b := <-results, <-results
	var winner outcome
	if a.err == nil && a.commit.State == WALAcquired && errors.Is(b.err, ErrContended) {
		winner = a
	} else if b.err == nil && b.commit.State == WALAcquired && errors.Is(a.err, ErrContended) {
		winner = b
	} else {
		wal.State = WALUncertain
		wal.Failure = "preflight CAS did not produce one success and one ConcurrentAccess"
		updateErr := store.Update(wal)
		restored, restoredWinner, acquiredVersion, restoreErr := restoreOwnedPreflight(ctx, backend, expected, first, second)
		if restoreErr == nil && restoredWinner != "" {
			result.Winner = restoredWinner
			result.RestoredChangeVersion = restored.ChangeVersion
			wal.State, wal.Winner, wal.AcquiredChangeVersion, wal.RestoredChangeVersion = WALResolved, restoredWinner, acquiredVersion, restored.ChangeVersion
			wal.Failure = ""
			if err := store.Update(wal); err != nil {
				return result, fmt.Errorf("preflight restored but WAL resolution failed: %w", err)
			}
		}
		if updateErr != nil {
			return result, fmt.Errorf("preflight WAL outcome update failed: %w", updateErr)
		}
		if restoreErr != nil {
			return result, fmt.Errorf("preflight CAS outcome is uncertain and restoration failed: %w", restoreErr)
		}
		return result, fmt.Errorf("preflight CAS did not produce one success and one ConcurrentAccess")
	}
	result.Winner = winner.name
	wal.State, wal.Winner, wal.AcquiredChangeVersion = WALAcquired, winner.name, winner.commit.Lease.ChangeVersion
	if err := store.Update(wal); err != nil {
		restored, restoreErr := Release(ctx, backend, expected.Moref, winner.commit.Lease)
		if restoreErr == nil {
			result.RestoredChangeVersion = restored.ChangeVersion
			wal.State, wal.RestoredChangeVersion = WALResolved, restored.ChangeVersion
			if resolutionErr := store.Update(wal); resolutionErr != nil {
				return result, fmt.Errorf("preflight WAL update failed and restored WAL resolution failed: %w", resolutionErr)
			}
		}
		return result, fmt.Errorf("preflight WAL acquired update failed: %w", err)
	}
	restored, err := Release(ctx, backend, expected.Moref, winner.commit.Lease)
	if err != nil {
		wal.State, wal.Failure = WALUncertain, "preflight restore failed"
		if updateErr := store.Update(wal); updateErr != nil {
			return result, fmt.Errorf("preflight restore failed and WAL update failed: %w", updateErr)
		}
		return result, fmt.Errorf("preflight restore failed: %w", err)
	}
	result.RestoredChangeVersion = restored.ChangeVersion
	wal.State, wal.RestoredChangeVersion, wal.Failure = WALResolved, restored.ChangeVersion, ""
	if err := store.Update(wal); err != nil {
		return result, fmt.Errorf("preflight restored but WAL resolution failed: %w", err)
	}
	return result, nil
}

func Release(ctx context.Context, backend Backend, moref string, lease Lease) (State, error) {
	if err := validateLease(moref, lease); err != nil {
		return State{}, err
	}
	ownershipCtx, ownershipCancel := context.WithTimeout(ctx, primaryMutationTimeout)
	current, err := backend.ReadLockState(ownershipCtx, moref)
	ownershipCancel()
	var restoreCtx context.Context
	var restoreCancel context.CancelFunc
	if err != nil {
		restoreCtx, restoreCancel = newRestorationContext(ctx)
		var readErr error
		current, readErr = backend.ReadLockState(restoreCtx, moref)
		if readErr != nil {
			restoreCancel()
			return State{}, fmt.Errorf("read lock for release: %v; fresh ownership read failed: %w", err, readErr)
		}
	} else {
		restoreCtx, restoreCancel = newRestorationContext(ctx)
	}
	defer restoreCancel()
	if current.Annotation != lease.OwnedAnnotation || current.ChangeVersion != lease.ChangeVersion || current.Moref != lease.Candidate.Moref || current.Name != lease.Candidate.Name || current.BIOSUUID != lease.Candidate.BIOSUUID || current.InstanceUUID != lease.Candidate.InstanceUUID {
		return State{}, fmt.Errorf("lock release refused foreign annotation")
	}
	return restoreOwned(restoreCtx, backend, moref, lease, current)
}

func restoreOwned(ctx context.Context, backend Backend, moref string, lease Lease, current State) (State, error) {
	if current.Annotation != lease.OwnedAnnotation || current.ChangeVersion != lease.ChangeVersion || current.Moref != lease.Candidate.Moref || current.Name != lease.Candidate.Name || current.BIOSUUID != lease.Candidate.BIOSUUID || current.InstanceUUID != lease.Candidate.InstanceUUID {
		return State{}, fmt.Errorf("lock release refused foreign annotation")
	}
	casErr := backend.CASAnnotation(ctx, moref, current.ChangeVersion, lease.OriginalAnnotation)
	if errors.Is(casErr, ErrContended) {
		return State{}, fmt.Errorf("restore original annotation: %w", ErrContended)
	}
	var restored State
	var readbackErr error
	var err error
	if casErr != nil {
		restored, err = reconcileRead(ctx, backend, moref)
		if err != nil {
			return State{}, fmt.Errorf("restore original annotation: %w; reconciliation failed: %v", casErr, err)
		}
	} else {
		restored, readbackErr = backend.ReadLockState(ctx, moref)
		if readbackErr != nil {
			restored, err = reconcileRead(ctx, backend, moref)
			if err != nil {
				return State{}, fmt.Errorf("lock release readback failed: %v; reconciliation failed: %w", readbackErr, err)
			}
		}
	}
	if !confirmsRestoration(restored, lease, current.ChangeVersion) {
		if casErr != nil {
			return State{}, fmt.Errorf("restore original annotation: %w; reconciliation did not confirm exact restoration", casErr)
		}
		if readbackErr != nil {
			return State{}, fmt.Errorf("lock release readback failed: %v; reconciliation did not confirm exact restoration", readbackErr)
		}
		return State{}, fmt.Errorf("lock release readback did not confirm restoration")
	}
	return restored, nil
}

func reconcileRead(parent context.Context, backend Backend, moref string) (State, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), reconciliationTimeout)
	defer cancel()
	return backend.ReadLockState(ctx, moref)
}

func newRestorationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), restorationTimeout)
}

func confirmsAcquisition(current State, lease Lease) bool {
	return current.Moref == lease.Candidate.Moref && current.Name == lease.Candidate.Name && current.BIOSUUID == lease.Candidate.BIOSUUID && current.InstanceUUID == lease.Candidate.InstanceUUID && current.Annotation == lease.OwnedAnnotation && current.ChangeVersion != "" && current.ChangeVersion != lease.OriginalChangeVersion
}

func confirmsRestoration(restored State, lease Lease, acquiredVersion string) bool {
	return restored.Moref == lease.Candidate.Moref && restored.Name == lease.Candidate.Name && restored.BIOSUUID == lease.Candidate.BIOSUUID && restored.InstanceUUID == lease.Candidate.InstanceUUID && restored.Annotation == lease.OriginalAnnotation && restored.ChangeVersion != "" && restored.ChangeVersion != lease.OriginalChangeVersion && restored.ChangeVersion != acquiredVersion
}

func restoreOwnedPreflight(ctx context.Context, backend Backend, expected Identity, leases ...Lease) (State, string, string, error) {
	restoreCtx, restoreCancel := newRestorationContext(ctx)
	defer restoreCancel()
	current, err := backend.ReadLockState(restoreCtx, expected.Moref)
	if err != nil {
		return State{}, "", "", err
	}
	if current.Moref != expected.Moref || current.Name != expected.Name || current.BIOSUUID != expected.BIOSUUID || current.InstanceUUID != expected.InstanceUUID || current.ChangeVersion == "" {
		return State{}, "", "", fmt.Errorf("preflight candidate identity is ambiguous")
	}
	for _, lease := range leases {
		if current.Annotation == lease.OwnedAnnotation && current.ChangeVersion != lease.OriginalChangeVersion {
			lease.ChangeVersion = current.ChangeVersion
			restored, err := restoreOwned(restoreCtx, backend, expected.Moref, lease, current)
			return restored, lease.Record.Actor, current.ChangeVersion, err
		}
	}
	return State{}, "", "", fmt.Errorf("preflight ownership cannot be proven")
}

func Verify(ctx context.Context, backend Backend, moref string, lease Lease) (State, error) {
	if err := validateLease(moref, lease); err != nil {
		return State{}, err
	}
	current, err := backend.ReadLockState(ctx, moref)
	if err != nil {
		return State{}, err
	}
	if current.Annotation != lease.OwnedAnnotation || current.ChangeVersion != lease.ChangeVersion || current.Moref != lease.Candidate.Moref || current.Name != lease.Candidate.Name || current.BIOSUUID != lease.Candidate.BIOSUUID || current.InstanceUUID != lease.Candidate.InstanceUUID {
		return State{}, fmt.Errorf("candidate annotation lock ownership changed")
	}
	return current, nil
}

func CleanupStale(ctx context.Context, backend Backend, expected Identity, minimumAge time.Duration, now time.Time) (State, error) {
	if minimumAge < 5*time.Minute || minimumAge > 7*24*time.Hour {
		return State{}, fmt.Errorf("stale lock age threshold is invalid")
	}
	readCtx, readCancel := context.WithTimeout(ctx, primaryMutationTimeout)
	current, err := backend.ReadLockState(readCtx, expected.Moref)
	readCancel()
	if err != nil {
		return State{}, err
	}
	if current.Moref != expected.Moref || current.Name != expected.Name || current.BIOSUUID != expected.BIOSUUID || current.InstanceUUID != expected.InstanceUUID {
		return State{}, fmt.Errorf("candidate identity does not match stale lock cleanup request")
	}
	original, record, err := Parse(current.Annotation)
	if err != nil {
		return State{}, err
	}
	started, err := time.Parse("20060102T150405Z", record.StartedAt)
	if err != nil || now.UTC().Before(started) || now.UTC().Sub(started) < minimumAge {
		return State{}, fmt.Errorf("candidate lock is not old enough for cleanup")
	}
	if record.CandidateMoref != expected.Moref {
		return State{}, fmt.Errorf("stale lock candidate does not match")
	}
	lease := Lease{Record: record, Candidate: expected, OriginalAnnotation: original, OwnedAnnotation: current.Annotation, OriginalChangeVersion: current.ChangeVersion, ChangeVersion: current.ChangeVersion}
	return Release(ctx, backend, expected.Moref, lease)
}

func Parse(annotation string) (string, Record, error) {
	if strings.Count(annotation, Delimiter) != 1 {
		return "", Record{}, fmt.Errorf("candidate annotation does not contain one valid reserved lock record")
	}
	original, payload, _ := strings.Cut(annotation, Delimiter)
	if len(original) > MaxOriginalBytes || len(payload) == 0 || len(payload) > MaxLockRecordBytes || strings.ContainsAny(payload, "\r\n") {
		return "", Record{}, fmt.Errorf("reserved lock record is invalid")
	}
	var record Record
	if err := canonicaljson.DecodeStrict([]byte(payload), MaxLockRecordBytes, &record); err != nil {
		return "", Record{}, fmt.Errorf("reserved lock record is invalid")
	}
	canonical, err := canonicaljson.Marshal(record)
	if err != nil || strings.TrimSuffix(string(canonical), "\n") != payload || record.SchemaVersion != 1 || !validActor(record.Actor) || !validRunID(record.RunID) || !validMoref(record.CandidateMoref) {
		return "", Record{}, fmt.Errorf("reserved lock record is invalid")
	}
	if _, err := time.Parse("20060102T150405Z", record.StartedAt); err != nil {
		return "", Record{}, fmt.Errorf("reserved lock timestamp is invalid")
	}
	return original, record, nil
}

func validateLease(moref string, lease Lease) error {
	if lease.ChangeVersion == "" {
		return fmt.Errorf("lock lease is invalid")
	}
	return validatePreparedLease(moref, lease)
}

func validatePreparedLease(moref string, lease Lease) error {
	original, record, err := Parse(lease.OwnedAnnotation)
	if err != nil || original != lease.OriginalAnnotation || record != lease.Record || lease.OriginalChangeVersion == "" || lease.Record.CandidateMoref != moref || lease.Candidate.Moref != moref || lease.Candidate.Name == "" || lease.Candidate.BIOSUUID == "" || lease.Candidate.InstanceUUID == "" || lease.OwnedAnnotation != lease.OriginalAnnotation+Delimiter+mustRecord(lease.Record) {
		return fmt.Errorf("lock lease is invalid")
	}
	return nil
}

func mustRecord(record Record) string {
	payload, _ := json.Marshal(record)
	return string(payload)
}

func validateIdentity(state State) error {
	if !validMoref(state.Moref) || state.Name == "" || state.BIOSUUID == "" || state.InstanceUUID == "" || state.ChangeVersion == "" {
		return fmt.Errorf("candidate lock identity is invalid")
	}
	return nil
}

func validMoref(value string) bool { return regexp.MustCompile(`^vm-[0-9]+$`).MatchString(value) }
func validActor(value string) bool {
	return regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`).MatchString(value)
}
func validRunID(value string) bool {
	return regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).MatchString(value)
}
