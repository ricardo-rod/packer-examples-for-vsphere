package vmlock

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
)

const ConfigWALKindV2 = "config-lock-preflight"

type ConfigWALIntentV2 struct {
	Name             string `json:"name"`
	Annotation       string `json:"annotation"`
	AnnotationSHA256 string `json:"annotation_sha256"`
	Value            string `json:"value"`
	ValueSHA256      string `json:"value_sha256"`
}

type ConfigWALV2 struct {
	SchemaVersion            int                 `json:"schema_version"`
	Primitive                string              `json:"primitive"`
	Kind                     string              `json:"kind"`
	State                    string              `json:"state"`
	OperationID              string              `json:"operation_id"`
	RunID                    string              `json:"run_id"`
	StartedAt                string              `json:"started_at"`
	Deadline                 string              `json:"deadline"`
	Candidate                Identity            `json:"candidate_identity"`
	OriginalAnnotation       string              `json:"original_annotation"`
	OriginalAnnotationSHA256 string              `json:"original_annotation_sha256"`
	OriginalChangeVersion    string              `json:"original_change_version"`
	ReservedKeyAbsent        bool                `json:"reserved_key_absent"`
	ReservedKey              string              `json:"reserved_key"`
	Intents                  []ConfigWALIntentV2 `json:"intended_configurations"`
	Winner                   string              `json:"winner"`
	AcquiredChangeVersion    string              `json:"acquired_change_version"`
	RestoredChangeVersion    string              `json:"restored_change_version"`
	Failure                  string              `json:"failure"`
}

type ConfigWALStoreV2 interface {
	CreateV2(ConfigWALV2) error
	UpdateV2(ConfigWALV2) error
}

type FileConfigWALV2 struct{ Path string }

func (f FileConfigWALV2) CreateV2(wal ConfigWALV2) error { return writeConfigWALV2(f.Path, wal, true) }
func (f FileConfigWALV2) UpdateV2(wal ConfigWALV2) error { return writeConfigWALV2(f.Path, wal, false) }
func (f FileConfigWALV2) LoadV2() (ConfigWALV2, error)   { return LoadConfigWALV2(f.Path) }

func NewConfigWALV2(operationID, runID, original, started, deadline string, leases [2]ConfigLeaseV2) ConfigWALV2 {
	digest := sha256.Sum256([]byte(original))
	wal := ConfigWALV2{SchemaVersion: 2, Primitive: PrimitiveV2, Kind: ConfigWALKindV2, State: WALIntent, OperationID: operationID, RunID: runID, StartedAt: started, Deadline: deadline, Candidate: leases[0].Candidate, OriginalAnnotation: original, OriginalAnnotationSHA256: hex.EncodeToString(digest[:]), OriginalChangeVersion: leases[0].OriginalChangeVersion, ReservedKeyAbsent: true, ReservedKey: ReservedKeyV2}
	for _, lease := range leases {
		annotationDigest, valueDigest := sha256.Sum256([]byte(lease.OwnedAnnotation)), sha256.Sum256([]byte(lease.ReservedValue))
		wal.Intents = append(wal.Intents, ConfigWALIntentV2{Name: lease.Name, Annotation: lease.OwnedAnnotation, AnnotationSHA256: hex.EncodeToString(annotationDigest[:]), Value: lease.ReservedValue, ValueSHA256: hex.EncodeToString(valueDigest[:])})
	}
	return wal
}

func LoadConfigWALV2(path string) (ConfigWALV2, error) {
	payload, err := securefile.Read(path, MaxWALBytes)
	if err != nil {
		return ConfigWALV2{}, err
	}
	var wal ConfigWALV2
	if canonicaljson.DecodeStrict(payload, MaxWALBytes, &wal) != nil {
		return ConfigWALV2{}, fmt.Errorf("config WAL is invalid")
	}
	canonical, err := canonicaljson.Marshal(wal)
	if err != nil || string(canonical) != string(payload) || validateConfigWALV2(wal) != nil {
		return ConfigWALV2{}, fmt.Errorf("config WAL is invalid")
	}
	return wal, nil
}

func writeConfigWALV2(path string, wal ConfigWALV2, create bool) error {
	if err := validateConfigWALV2(wal); err != nil {
		return err
	}
	payload, err := canonicaljson.Marshal(wal)
	if err != nil || len(payload) > MaxWALBytes {
		return fmt.Errorf("config WAL is invalid or exceeds size bound")
	}
	if create {
		_, err = securefile.WriteNew(path, payload)
	} else {
		_, err = securefile.Replace(path, payload)
	}
	return err
}

func validateConfigWALV2(wal ConfigWALV2) error {
	if wal.SchemaVersion != 2 || wal.Primitive != PrimitiveV2 || wal.Kind != ConfigWALKindV2 || !validOperationID(wal.OperationID) || !validRunID(wal.RunID) || wal.ReservedKey != ReservedKeyV2 || !wal.ReservedKeyAbsent || len(wal.Intents) != 2 || wal.Candidate.Moref == "" || wal.Candidate.Name == "" || wal.Candidate.BIOSUUID == "" || wal.Candidate.InstanceUUID == "" || wal.OriginalChangeVersion == "" || len(wal.OriginalAnnotation) > MaxOriginalBytes {
		return fmt.Errorf("config WAL is invalid")
	}
	started, startedErr := time.Parse("20060102T150405Z", wal.StartedAt)
	deadline, deadlineErr := time.Parse("20060102T150405Z", wal.Deadline)
	digest := sha256.Sum256([]byte(wal.OriginalAnnotation))
	if startedErr != nil || deadlineErr != nil || !deadline.After(started) || deadline.Sub(started) > 45*time.Second || wal.OriginalAnnotationSHA256 != hex.EncodeToString(digest[:]) {
		return fmt.Errorf("config WAL timing or original state is invalid")
	}
	for index, intent := range wal.Intents {
		annotationDigest, valueDigest := sha256.Sum256([]byte(intent.Annotation)), sha256.Sum256([]byte(intent.Value))
		var config ConfigRecordV2
		decodeErr := canonicaljson.DecodeStrict([]byte(intent.Value), MaxConfigRecordBytes, &config)
		suffix := []string{"-a", "-b"}[index]
		if intent.Name != []string{"preflight-a", "preflight-b"}[index] || intent.AnnotationSHA256 != hex.EncodeToString(annotationDigest[:]) || intent.ValueSHA256 != hex.EncodeToString(valueDigest[:]) || decodeErr != nil || config.CandidateMoref != wal.Candidate.Moref || config.OperationID != wal.OperationID || config.RunID != wal.RunID || config.StartedAt != wal.StartedAt || !strings.HasSuffix(config.Actor, suffix) || validateReservedValueV2(intent.Value, intent.Annotation) != nil || validateOwnedAnnotationV2(wal.OriginalAnnotation, intent.Annotation, config) != nil {
			return fmt.Errorf("config WAL intent is invalid")
		}
	}
	if wal.Intents[0].Annotation == wal.Intents[1].Annotation || wal.Intents[0].Value == wal.Intents[1].Value {
		return fmt.Errorf("config WAL intents are not distinct")
	}
	validWinner := wal.Winner == "preflight-a" || wal.Winner == "preflight-b"
	advanced := wal.AcquiredChangeVersion != "" && wal.AcquiredChangeVersion != wal.OriginalChangeVersion
	restored := wal.RestoredChangeVersion != "" && wal.RestoredChangeVersion != wal.OriginalChangeVersion && wal.RestoredChangeVersion != wal.AcquiredChangeVersion
	validFailure := wal.Failure != "" && len([]byte(wal.Failure)) <= MaxWALFailureBytes
	switch wal.State {
	case WALIntent:
		if wal.Winner != "" || wal.AcquiredChangeVersion != "" || wal.RestoredChangeVersion != "" || wal.Failure != "" {
			return fmt.Errorf("config WAL intent state is invalid")
		}
	case WALAcquired:
		if !validWinner || !advanced || wal.RestoredChangeVersion != "" || wal.Failure != "" {
			return fmt.Errorf("config WAL acquired state is invalid")
		}
	case WALFailed:
		if wal.Winner != "" || wal.AcquiredChangeVersion != "" || wal.RestoredChangeVersion != "" || !validFailure {
			return fmt.Errorf("config WAL failed state is invalid")
		}
	case WALUncertain:
		if !validFailure || wal.RestoredChangeVersion != "" || (wal.Winner == "") != (wal.AcquiredChangeVersion == "") || wal.Winner != "" && (!validWinner || !advanced) {
			return fmt.Errorf("config WAL uncertain state is invalid")
		}
	case WALResolved:
		if !validWinner || !advanced || !restored || wal.Failure != "" {
			return fmt.Errorf("config WAL resolved state is invalid")
		}
	default:
		return fmt.Errorf("config WAL state is invalid")
	}
	return nil
}
