package vmlock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
)

const MaxWALBytes = 512 * 1024
const MaxWALFailureBytes = 256

const (
	WALIntent    = "intent"
	WALAcquired  = "acquired"
	WALFailed    = "failed"
	WALUncertain = "uncertain"
	WALResolved  = "resolved"
)

type WALIntentRecord struct {
	Name       string `json:"name"`
	Annotation string `json:"annotation"`
	SHA256     string `json:"sha256"`
}

type WAL struct {
	SchemaVersion         int               `json:"schema_version"`
	Kind                  string            `json:"kind"`
	State                 string            `json:"state"`
	OperationID           string            `json:"operation_id"`
	RunID                 string            `json:"run_id"`
	StartedAt             string            `json:"started_at"`
	Deadline              string            `json:"deadline"`
	Candidate             Identity          `json:"candidate_identity"`
	OriginalAnnotation    string            `json:"original_annotation"`
	OriginalChangeVersion string            `json:"original_change_version"`
	IntendedAnnotations   []WALIntentRecord `json:"intended_annotations"`
	Winner                string            `json:"winner"`
	AcquiredChangeVersion string            `json:"acquired_change_version"`
	RestoredChangeVersion string            `json:"restored_change_version"`
	Failure               string            `json:"failure"`
}

type walStore interface {
	Create(WAL) error
	Update(WAL) error
	Load() (WAL, error)
}

type FileWAL struct{ Path string }

func (f FileWAL) Create(wal WAL) error { return writeWAL(f.Path, wal, true) }
func (f FileWAL) Update(wal WAL) error { return writeWAL(f.Path, wal, false) }
func (f FileWAL) Load() (WAL, error)   { return LoadWAL(f.Path) }

type IntentHandle struct {
	wal WAL
}

func PublishIntent(store FileWAL, wal WAL) (IntentHandle, error) {
	return publishIntent(store, wal)
}

func publishIntent(store walStore, wal WAL) (IntentHandle, error) {
	if wal.State != WALIntent {
		return IntentHandle{}, fmt.Errorf("WAL intent is invalid")
	}
	if err := store.Create(wal); err != nil {
		return IntentHandle{}, err
	}
	return IntentHandle{wal: wal}, nil
}

func LoadIntent(store FileWAL) (IntentHandle, error) {
	wal, err := store.Load()
	if err != nil || wal.State != WALIntent {
		return IntentHandle{}, fmt.Errorf("durable WAL intent is unavailable")
	}
	return IntentHandle{wal: wal}, nil
}

func NewWAL(kind, operationID, runID, startedAt, deadline string, leases ...Lease) WAL {
	wal := WAL{SchemaVersion: 1, Kind: kind, State: WALIntent, OperationID: operationID, RunID: runID, StartedAt: startedAt, Deadline: deadline}
	if len(leases) == 0 {
		return wal
	}
	wal.Candidate = leases[0].Candidate
	wal.OriginalAnnotation = leases[0].OriginalAnnotation
	wal.OriginalChangeVersion = leases[0].OriginalChangeVersion
	for _, lease := range leases {
		digest := sha256.Sum256([]byte(lease.OwnedAnnotation))
		name := lease.Record.Actor
		if len(leases) == 1 {
			name = "owner"
		}
		wal.IntendedAnnotations = append(wal.IntendedAnnotations, WALIntentRecord{Name: name, Annotation: lease.OwnedAnnotation, SHA256: hex.EncodeToString(digest[:])})
	}
	return wal
}

func LoadWAL(path string) (WAL, error) {
	payload, err := securefile.Read(path, MaxWALBytes)
	if err != nil {
		return WAL{}, err
	}
	var wal WAL
	if err := canonicaljson.DecodeStrict(payload, MaxWALBytes, &wal); err != nil {
		return WAL{}, fmt.Errorf("WAL is invalid")
	}
	canonical, err := canonicaljson.Marshal(wal)
	if err != nil || string(canonical) != string(payload) || validateWAL(wal) != nil {
		return WAL{}, fmt.Errorf("WAL is invalid")
	}
	return wal, nil
}

func writeWAL(path string, wal WAL, create bool) error {
	if err := validateWAL(wal); err != nil {
		return err
	}
	payload, err := canonicaljson.Marshal(wal)
	if err != nil || len(payload) > MaxWALBytes {
		return fmt.Errorf("WAL is invalid or exceeds size bound")
	}
	if create {
		_, err = securefile.WriteNew(path, payload)
	} else {
		_, err = securefile.Replace(path, payload)
	}
	return err
}

func validateWAL(wal WAL) error {
	validState := wal.State == WALIntent || wal.State == WALAcquired || wal.State == WALFailed || wal.State == WALUncertain || wal.State == WALResolved
	expectedIntents := 1
	if wal.Kind == "preflight" {
		expectedIntents = 2
	} else if wal.Kind != "acquire" {
		return fmt.Errorf("WAL kind is invalid")
	}
	if wal.SchemaVersion != 1 || !validState || !validOperationID(wal.OperationID) || !validRunID(wal.RunID) || wal.StartedAt == "" || wal.Deadline == "" || wal.Candidate.Moref == "" || wal.Candidate.Name == "" || wal.Candidate.BIOSUUID == "" || wal.Candidate.InstanceUUID == "" || wal.OriginalChangeVersion == "" || len(wal.IntendedAnnotations) != expectedIntents {
		return fmt.Errorf("WAL is invalid")
	}
	started, startedErr := time.Parse("20060102T150405Z", wal.StartedAt)
	deadline, deadlineErr := time.Parse("20060102T150405Z", wal.Deadline)
	if startedErr != nil || deadlineErr != nil || !deadline.After(started) || len(wal.OriginalAnnotation) > MaxOriginalBytes {
		return fmt.Errorf("WAL timing or original annotation is invalid")
	}
	expectedNames := []string{"owner"}
	if wal.Kind == "preflight" {
		expectedNames = []string{"preflight-a", "preflight-b"}
	}
	for index, intent := range wal.IntendedAnnotations {
		digest := sha256.Sum256([]byte(intent.Annotation))
		original, record, err := Parse(intent.Annotation)
		if err != nil || original != wal.OriginalAnnotation || record.CandidateMoref != wal.Candidate.Moref || intent.Name != expectedNames[index] || record.Actor != intent.Name && wal.Kind == "preflight" || intent.SHA256 != hex.EncodeToString(digest[:]) {
			return fmt.Errorf("WAL intent is invalid")
		}
	}
	validWinner := wal.Winner == "owner"
	if wal.Kind == "preflight" {
		validWinner = wal.Winner == "preflight-a" || wal.Winner == "preflight-b"
	}
	validFailure := wal.Failure != "" && len([]byte(wal.Failure)) <= MaxWALFailureBytes
	acquiredAdvanced := wal.AcquiredChangeVersion != "" && wal.AcquiredChangeVersion != wal.OriginalChangeVersion
	restoredAdvanced := wal.RestoredChangeVersion != "" && wal.RestoredChangeVersion != wal.OriginalChangeVersion && wal.RestoredChangeVersion != wal.AcquiredChangeVersion
	switch wal.State {
	case WALIntent:
		if wal.Winner != "" || wal.AcquiredChangeVersion != "" || wal.RestoredChangeVersion != "" || wal.Failure != "" {
			return fmt.Errorf("WAL intent state is invalid")
		}
	case WALAcquired:
		if !validWinner || !acquiredAdvanced || wal.RestoredChangeVersion != "" || wal.Failure != "" {
			return fmt.Errorf("WAL acquired state is invalid")
		}
	case WALFailed:
		if wal.Winner != "" || wal.AcquiredChangeVersion != "" || wal.RestoredChangeVersion != "" || !validFailure {
			return fmt.Errorf("WAL failed state is invalid")
		}
	case WALUncertain:
		withoutOwner := wal.Winner == "" && wal.AcquiredChangeVersion == ""
		withOwner := validWinner && acquiredAdvanced
		if !validFailure || wal.RestoredChangeVersion != "" || !withoutOwner && !withOwner {
			return fmt.Errorf("WAL uncertain state is invalid")
		}
	case WALResolved:
		if !validWinner || !acquiredAdvanced || !restoredAdvanced || wal.Failure != "" {
			return fmt.Errorf("WAL resolved state is invalid")
		}
	}
	return nil
}

func validateIntentForLease(handle IntentHandle, lease Lease) error {
	wal := handle.wal
	if wal.State != WALIntent || wal.Candidate != lease.Candidate || wal.OriginalAnnotation != lease.OriginalAnnotation || wal.OriginalChangeVersion != lease.OriginalChangeVersion {
		return fmt.Errorf("durable WAL intent does not match prepared lease")
	}
	for _, intent := range wal.IntendedAnnotations {
		if intent.Annotation == lease.OwnedAnnotation {
			return nil
		}
	}
	return fmt.Errorf("durable WAL intent does not contain prepared lease")
}

func validOperationID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
