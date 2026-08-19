package vmlock

import (
	"bytes"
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
	ReservedKeyV2        = "packer.validation.lock.v2"
	PrimitiveV2          = "annotation-extra-config-v2"
	DelimiterV2          = "\n\n--- PACKER VALIDATION LOCK v2 ---\n"
	MaxConfigRecordBytes = 1024
)

var ErrConfigContended = errors.New("candidate configuration changed concurrently")
var ErrConfigRecoveryRequired = errors.New("config preflight recovery required")

type ConfigRecoveryRequiredError struct {
	OperationOutcome       string
	ProviderRecovery       string
	WALPersistenceFailures []string
}

func (e *ConfigRecoveryRequiredError) Error() string {
	persistence := "none"
	if len(e.WALPersistenceFailures) != 0 {
		persistence = strings.Join(e.WALPersistenceFailures, ",")
	}
	return fmt.Sprintf("config preflight recovery required (operation=%s, provider_recovery=%s, wal_persistence=%s)", e.OperationOutcome, e.ProviderRecovery, persistence)
}

func (e *ConfigRecoveryRequiredError) Is(target error) bool {
	return target == ErrConfigRecoveryRequired
}

type ExtraConfigEntryV2 struct {
	Key   string
	Value string
}

type ConfigStateV2 struct {
	Identity
	Annotation    string
	ChangeVersion string
	ExtraConfig   []ExtraConfigEntryV2
}

type ConfigBackendV2 interface {
	ReadConfigStateV2(context.Context, string) (ConfigStateV2, error)
	CASConfigV2(context.Context, string, string, string, string) error
	RestoreConfigV2(context.Context, string, string, string) error
}

type AnnotationRecordV2 struct {
	Actor          string `json:"actor"`
	CandidateMoref string `json:"candidate_moref"`
	OperationID    string `json:"operation_id"`
	Primitive      string `json:"primitive"`
	RunID          string `json:"run_id"`
	SchemaVersion  int    `json:"schema_version"`
	StartedAt      string `json:"started_at"`
}

type ConfigRecordV2 struct {
	Actor                 string `json:"actor"`
	CandidateMoref        string `json:"candidate_moref"`
	OperationID           string `json:"operation_id"`
	OwnedAnnotationSHA256 string `json:"owned_annotation_sha256"`
	Primitive             string `json:"primitive"`
	RunID                 string `json:"run_id"`
	SchemaVersion         int    `json:"schema_version"`
	StartedAt             string `json:"started_at"`
}

type ConfigLeaseV2 struct {
	Name                  string
	Candidate             Identity
	OriginalAnnotation    string
	OwnedAnnotation       string
	ReservedValue         string
	OriginalChangeVersion string
	ChangeVersion         string
}

type ConfigPreflightResultV2 struct {
	Identity              Identity `json:"candidate_identity"`
	OriginalChangeVersion string   `json:"original_change_version"`
	AcquiredChangeVersion string   `json:"acquired_change_version"`
	RestoredChangeVersion string   `json:"restored_change_version"`
	Winner                string   `json:"winner"`
}

type configCommitResult struct {
	lease ConfigLeaseV2
	err   error
}

func PrepareConfigPreflightV2(ctx context.Context, backend ConfigBackendV2, expected Identity, operationID, runID, actor string, started time.Time) ([2]ConfigLeaseV2, error) {
	var leases [2]ConfigLeaseV2
	state, err := backend.ReadConfigStateV2(ctx, expected.Moref)
	if err != nil {
		return leases, fmt.Errorf("read candidate configuration: %w", err)
	}
	if state.Identity != expected || validateIdentity(State{Moref: state.Moref, Name: state.Name, BIOSUUID: state.BIOSUUID, InstanceUUID: state.InstanceUUID, ChangeVersion: state.ChangeVersion}) != nil {
		return leases, fmt.Errorf("preflight candidate identity mismatch")
	}
	if len(state.Annotation) > MaxOriginalBytes || strings.Contains(state.Annotation, DelimiterV2) {
		return leases, fmt.Errorf("candidate annotation is unsafe for config preflight")
	}
	if err := requireReservedKeyAbsent(state.ExtraConfig); err != nil {
		return leases, err
	}
	if !validOperationID(operationID) || !validRunID(runID) || !validActor(actor) || len(actor) > 29 || started.IsZero() {
		return leases, fmt.Errorf("config preflight record is invalid")
	}
	for index, suffix := range []string{"a", "b"} {
		name := "preflight-" + suffix
		recordActor := actor + "-" + suffix
		annotationRecord := AnnotationRecordV2{Actor: recordActor, CandidateMoref: expected.Moref, OperationID: operationID, Primitive: PrimitiveV2, RunID: runID, SchemaVersion: 2, StartedAt: started.UTC().Format("20060102T150405Z")}
		annotationPayload, marshalErr := canonicaljson.Marshal(annotationRecord)
		if marshalErr != nil {
			return leases, marshalErr
		}
		annotationPayload = bytes.TrimSuffix(annotationPayload, []byte{'\n'})
		owned := state.Annotation + DelimiterV2 + string(annotationPayload)
		digest := sha256.Sum256([]byte(owned))
		configRecord := ConfigRecordV2{Actor: recordActor, CandidateMoref: expected.Moref, OperationID: operationID, OwnedAnnotationSHA256: hex.EncodeToString(digest[:]), Primitive: PrimitiveV2, RunID: runID, SchemaVersion: 2, StartedAt: annotationRecord.StartedAt}
		valuePayload, marshalErr := canonicaljson.Marshal(configRecord)
		if marshalErr != nil {
			return leases, marshalErr
		}
		value := strings.TrimSuffix(string(valuePayload), "\n")
		if len(annotationPayload) > MaxConfigRecordBytes || len(value) > MaxConfigRecordBytes || validateReservedValueV2(value, owned) != nil {
			return leases, fmt.Errorf("config preflight record exceeds bound")
		}
		leases[index] = ConfigLeaseV2{Name: name, Candidate: expected, OriginalAnnotation: state.Annotation, OwnedAnnotation: owned, ReservedValue: value, OriginalChangeVersion: state.ChangeVersion}
	}
	return leases, nil
}

func RunConfigPreflightV2(ctx context.Context, backend ConfigBackendV2, expected Identity, operationID, runID, actor string, started time.Time, deadline string, store ConfigWALStoreV2) (ConfigPreflightResultV2, error) {
	leases, err := PrepareConfigPreflightV2(ctx, backend, expected, operationID, runID, actor, started)
	if err != nil {
		return ConfigPreflightResultV2{}, err
	}
	result := ConfigPreflightResultV2{Identity: expected, OriginalChangeVersion: leases[0].OriginalChangeVersion}
	wal := NewConfigWALV2(operationID, runID, leases[0].OriginalAnnotation, started.UTC().Format("20060102T150405Z"), deadline, leases)
	if err := store.CreateV2(wal); err != nil {
		return result, fmt.Errorf("publish config preflight WAL intent: %w", err)
	}
	results := make(chan configCommitResult, 2)
	for _, lease := range leases {
		go func(candidate ConfigLeaseV2) {
			committed, commitErr := commitConfigV2(ctx, backend, candidate)
			results <- configCommitResult{lease: committed, err: commitErr}
		}(lease)
	}
	first, second := <-results, <-results
	winner, loser, exact := selectConfigWinner(first, second)
	if !exact {
		var persistenceFailures []string
		wal.State, wal.Failure = WALUncertain, "config CAS did not produce one success and one ConcurrentAccess"
		if err := store.UpdateV2(wal); err != nil {
			persistenceFailures = append(persistenceFailures, WALUncertain)
		}
		restored, recovered, recoveryErr := recoverAndRestoreConfigV2(ctx, backend, leases)
		if recoveryErr == nil {
			result.Winner, result.AcquiredChangeVersion, result.RestoredChangeVersion = recovered.Name, recovered.ChangeVersion, restored.ChangeVersion
			wal.State, wal.Winner, wal.AcquiredChangeVersion, wal.RestoredChangeVersion, wal.Failure = WALResolved, recovered.Name, recovered.ChangeVersion, restored.ChangeVersion, ""
			if err := store.UpdateV2(wal); err != nil {
				persistenceFailures = append(persistenceFailures, WALResolved)
			}
			return result, configRecoveryRequired("cas-outcome-uncertain", "restored", persistenceFailures)
		}
		return result, configRecoveryRequired("cas-outcome-uncertain", "failed", persistenceFailures)
	}
	_ = loser
	result.Winner, result.AcquiredChangeVersion = winner.lease.Name, winner.lease.ChangeVersion
	wal.State, wal.Winner, wal.AcquiredChangeVersion = WALAcquired, result.Winner, result.AcquiredChangeVersion
	if err := store.UpdateV2(wal); err != nil {
		persistenceFailures := []string{WALAcquired}
		restored, restoreErr := restoreConfigV2(ctx, backend, winner.lease)
		if restoreErr == nil {
			result.RestoredChangeVersion = restored.ChangeVersion
			wal.State, wal.RestoredChangeVersion = WALResolved, restored.ChangeVersion
			if resolutionErr := store.UpdateV2(wal); resolutionErr != nil {
				persistenceFailures = append(persistenceFailures, WALResolved)
			}
			return result, configRecoveryRequired("acquired", "restored", persistenceFailures)
		} else {
			wal.State, wal.Failure = WALUncertain, "config preflight persistence and restoration failed"
			if uncertainErr := store.UpdateV2(wal); uncertainErr != nil {
				persistenceFailures = append(persistenceFailures, WALUncertain)
			}
			return result, configRecoveryRequired("acquired", "failed", persistenceFailures)
		}
	}
	restored, err := restoreConfigV2(ctx, backend, winner.lease)
	if err != nil {
		wal.State, wal.Failure = WALUncertain, "config preflight restoration failed"
		var persistenceFailures []string
		if updateErr := store.UpdateV2(wal); updateErr != nil {
			persistenceFailures = append(persistenceFailures, WALUncertain)
		}
		return result, configRecoveryRequired("restoration-failed", "failed", persistenceFailures)
	}
	result.RestoredChangeVersion = restored.ChangeVersion
	wal.State, wal.RestoredChangeVersion = WALResolved, restored.ChangeVersion
	if err := store.UpdateV2(wal); err != nil {
		return result, configRecoveryRequired("restored", "restored", []string{WALResolved})
	}
	return result, nil
}

func configRecoveryRequired(operation, providerRecovery string, persistenceFailures []string) error {
	return &ConfigRecoveryRequiredError{OperationOutcome: operation, ProviderRecovery: providerRecovery, WALPersistenceFailures: append([]string(nil), persistenceFailures...)}
}

func commitConfigV2(parent context.Context, backend ConfigBackendV2, lease ConfigLeaseV2) (ConfigLeaseV2, error) {
	ctx, cancel := context.WithTimeout(parent, primaryMutationTimeout)
	defer cancel()
	err := backend.CASConfigV2(ctx, lease.Candidate.Moref, lease.OriginalChangeVersion, lease.OwnedAnnotation, lease.ReservedValue)
	if errors.Is(err, ErrConfigContended) {
		return lease, ErrConfigContended
	}
	var state ConfigStateV2
	var readErr error
	if err != nil {
		state, readErr = reconcileConfigRead(parent, backend, lease.Candidate.Moref)
	} else {
		state, readErr = backend.ReadConfigStateV2(ctx, lease.Candidate.Moref)
		if readErr != nil {
			state, readErr = reconcileConfigRead(parent, backend, lease.Candidate.Moref)
		}
	}
	if readErr != nil || !confirmsConfigAcquisition(state, lease) {
		return lease, fmt.Errorf("config CAS outcome is uncertain")
	}
	lease.ChangeVersion = state.ChangeVersion
	return lease, nil
}

func restoreConfigV2(parent context.Context, backend ConfigBackendV2, lease ConfigLeaseV2) (ConfigStateV2, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), restorationTimeout)
	defer cancel()
	current, err := backend.ReadConfigStateV2(ctx, lease.Candidate.Moref)
	if err != nil || !confirmsConfigAcquisition(current, lease) {
		return ConfigStateV2{}, fmt.Errorf("config restoration ownership is uncertain")
	}
	err = backend.RestoreConfigV2(ctx, lease.Candidate.Moref, current.ChangeVersion, lease.OriginalAnnotation)
	if errors.Is(err, ErrConfigContended) {
		return ConfigStateV2{}, ErrConfigContended
	}
	var restored ConfigStateV2
	var readErr error
	if err != nil {
		restored, readErr = reconcileConfigRead(parent, backend, lease.Candidate.Moref)
	} else {
		restored, readErr = backend.ReadConfigStateV2(ctx, lease.Candidate.Moref)
		if readErr != nil {
			restored, readErr = reconcileConfigRead(parent, backend, lease.Candidate.Moref)
		}
	}
	if readErr != nil || restored.Identity != lease.Candidate || restored.Annotation != lease.OriginalAnnotation || restored.ChangeVersion == "" || restored.ChangeVersion == lease.OriginalChangeVersion || restored.ChangeVersion == current.ChangeVersion || countReservedKey(restored.ExtraConfig) != 0 {
		return ConfigStateV2{}, fmt.Errorf("config restoration outcome is uncertain")
	}
	return restored, nil
}

func recoverAndRestoreConfigV2(ctx context.Context, backend ConfigBackendV2, leases [2]ConfigLeaseV2) (ConfigStateV2, ConfigLeaseV2, error) {
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), restorationTimeout)
	defer cancel()
	state, err := backend.ReadConfigStateV2(recovery, leases[0].Candidate.Moref)
	if err != nil {
		return ConfigStateV2{}, ConfigLeaseV2{}, err
	}
	for _, lease := range leases {
		if confirmsConfigAcquisition(state, lease) {
			lease.ChangeVersion = state.ChangeVersion
			restored, restoreErr := restoreConfigV2(recovery, backend, lease)
			return restored, lease, restoreErr
		}
	}
	return ConfigStateV2{}, ConfigLeaseV2{}, fmt.Errorf("config preflight ownership cannot be proven")
}

func reconcileConfigRead(parent context.Context, backend ConfigBackendV2, moref string) (ConfigStateV2, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), reconciliationTimeout)
	defer cancel()
	return backend.ReadConfigStateV2(ctx, moref)
}

func selectConfigWinner(a, b configCommitResult) (configCommitResult, configCommitResult, bool) {
	if a.err == nil && errors.Is(b.err, ErrConfigContended) {
		return a, b, true
	}
	if b.err == nil && errors.Is(a.err, ErrConfigContended) {
		return b, a, true
	}
	return a, b, false
}

func confirmsConfigAcquisition(state ConfigStateV2, lease ConfigLeaseV2) bool {
	return state.Identity == lease.Candidate && state.Annotation == lease.OwnedAnnotation && state.ChangeVersion != "" && state.ChangeVersion != lease.OriginalChangeVersion && exactReservedValue(state.ExtraConfig, lease.ReservedValue)
}

func requireReservedKeyAbsent(entries []ExtraConfigEntryV2) error {
	if countReservedKey(entries) != 0 {
		return fmt.Errorf("reserved config key is not absent")
	}
	return nil
}

func countReservedKey(entries []ExtraConfigEntryV2) int {
	count := 0
	for _, entry := range entries {
		if entry.Key == ReservedKeyV2 {
			count++
		}
	}
	return count
}

func exactReservedValue(entries []ExtraConfigEntryV2, expected string) bool {
	count := 0
	for _, entry := range entries {
		if entry.Key == ReservedKeyV2 {
			count++
			if entry.Value != expected || validateReservedValueV2(entry.Value, "") != nil {
				return false
			}
		}
	}
	return count == 1
}

func validateReservedValueV2(value, ownedAnnotation string) error {
	if value == "" || len(value) > MaxConfigRecordBytes || strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("reserved config record is invalid")
	}
	var record ConfigRecordV2
	if canonicaljson.DecodeStrict([]byte(value), MaxConfigRecordBytes, &record) != nil {
		return fmt.Errorf("reserved config record is invalid")
	}
	canonical, err := canonicaljson.Marshal(record)
	decodedHash, hashErr := hex.DecodeString(record.OwnedAnnotationSHA256)
	if err != nil || hashErr != nil || len(decodedHash) != sha256.Size || strings.TrimSuffix(string(canonical), "\n") != value || record.SchemaVersion != 2 || record.Primitive != PrimitiveV2 || !validOperationID(record.OperationID) || !validRunID(record.RunID) || !validActor(record.Actor) || !validMoref(record.CandidateMoref) {
		return fmt.Errorf("reserved config record is invalid")
	}
	if _, err := time.Parse("20060102T150405Z", record.StartedAt); err != nil {
		return fmt.Errorf("reserved config record is invalid")
	}
	if ownedAnnotation != "" {
		digest := sha256.Sum256([]byte(ownedAnnotation))
		if record.OwnedAnnotationSHA256 != hex.EncodeToString(digest[:]) {
			return fmt.Errorf("reserved config annotation hash is invalid")
		}
	}
	return nil
}

func validateOwnedAnnotationV2(original, owned string, config ConfigRecordV2) error {
	if !strings.HasPrefix(owned, original+DelimiterV2) || strings.Count(owned[len(original):], DelimiterV2) != 1 {
		return fmt.Errorf("owned annotation is invalid")
	}
	payload := strings.TrimPrefix(owned, original+DelimiterV2)
	if payload == "" || len(payload) > MaxConfigRecordBytes || strings.ContainsAny(payload, "\r\n") {
		return fmt.Errorf("owned annotation is invalid")
	}
	var record AnnotationRecordV2
	if canonicaljson.DecodeStrict([]byte(payload), MaxConfigRecordBytes, &record) != nil {
		return fmt.Errorf("owned annotation is invalid")
	}
	canonical, err := canonicaljson.Marshal(record)
	if err != nil || strings.TrimSuffix(string(canonical), "\n") != payload || record.SchemaVersion != 2 || record.Primitive != PrimitiveV2 || record.Actor != config.Actor || record.CandidateMoref != config.CandidateMoref || record.OperationID != config.OperationID || record.RunID != config.RunID || record.StartedAt != config.StartedAt {
		return fmt.Errorf("owned annotation is invalid")
	}
	return nil
}
