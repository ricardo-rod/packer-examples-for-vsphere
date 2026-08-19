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

const (
	LockVMPreflightWALKindV3 = "lock-vm-preflight"
	LockVMAcquireWALKindV3   = "lock-vm-acquire"
)

type LockVMWALIntentV3 struct {
	Name        string `json:"name"`
	Value       string `json:"value"`
	ValueSHA256 string `json:"value_sha256"`
}

type LockVMWALV3 struct {
	SchemaVersion                     int                 `json:"schema_version"`
	Primitive                         string              `json:"primitive"`
	Kind                              string              `json:"kind"`
	State                             string              `json:"state"`
	OperationID                       string              `json:"operation_id"`
	RunID                             string              `json:"run_id"`
	StartedAt                         string              `json:"started_at"`
	Deadline                          string              `json:"deadline"`
	Authority                         Identity            `json:"lock_identity"`
	Target                            Identity            `json:"candidate_identity"`
	OriginalReservedKeyAbsent         bool                `json:"original_reserved_key_absent"`
	OriginalChangeVersion             string              `json:"original_change_version"`
	ReservedKey                       string              `json:"reserved_key"`
	Intents                           []LockVMWALIntentV3 `json:"intended_values"`
	Winner                            string              `json:"winner"`
	AcquiredChangeVersion             string              `json:"acquired_change_version"`
	OwnerValueSHA256                  string              `json:"owner_value_sha256"`
	AcquisitionProofSHA256            string              `json:"acquisition_proof_sha256"`
	RestoredChangeVersion             string              `json:"restored_change_version"`
	RestorationReservedKeyCount       *int                `json:"restoration_reserved_key_count,omitempty"`
	RestorationAuthorityIdentityExact bool                `json:"restoration_authority_identity_exact,omitempty"`
	RestorationTargetIdentityExact    bool                `json:"restoration_target_identity_exact,omitempty"`
	Failure                           string              `json:"failure"`
}

type LockVMWALStoreV3 interface {
	CreateV3(LockVMWALV3) error
	UpdateV3(LockVMWALV3) error
}

type LockVMWALStoreV3Full interface {
	LockVMWALStoreV3
	LoadV3() (LockVMWALV3, error)
}

type FileLockVMWALV3 struct{ Path string }

func (f FileLockVMWALV3) CreateV3(wal LockVMWALV3) error { return writeLockVMWALV3(f.Path, wal, true) }
func (f FileLockVMWALV3) UpdateV3(wal LockVMWALV3) error { return writeLockVMWALV3(f.Path, wal, false) }
func (f FileLockVMWALV3) LoadV3() (LockVMWALV3, error)   { return LoadLockVMWALV3(f.Path) }

func NewLockVMWALV3(operationID, runID, started, deadline string, leases [2]LockVMLeaseV3) LockVMWALV3 {
	wal := LockVMWALV3{SchemaVersion: 3, Primitive: PrimitiveV3, Kind: LockVMPreflightWALKindV3, State: WALIntent, OperationID: operationID, RunID: runID, StartedAt: started, Deadline: deadline, Authority: leases[0].Authority, Target: leases[0].Target, OriginalReservedKeyAbsent: true, OriginalChangeVersion: leases[0].OriginalChangeVersion, ReservedKey: ReservedKeyV3}
	for _, lease := range leases {
		digest := sha256.Sum256([]byte(lease.Value))
		wal.Intents = append(wal.Intents, LockVMWALIntentV3{Name: lease.Name, Value: lease.Value, ValueSHA256: hex.EncodeToString(digest[:])})
	}
	return wal
}

func NewLockVMAcquireWALV3(operationID, runID, started, deadline string, lease LockVMLeaseV3) LockVMWALV3 {
	digest := sha256.Sum256([]byte(lease.Value))
	return LockVMWALV3{
		SchemaVersion: 3, Primitive: PrimitiveV3, Kind: LockVMAcquireWALKindV3,
		State: WALIntent, OperationID: operationID, RunID: runID, StartedAt: started, Deadline: deadline,
		Authority: lease.Authority, Target: lease.Target, OriginalReservedKeyAbsent: true,
		OriginalChangeVersion: lease.OriginalChangeVersion, ReservedKey: ReservedKeyV3,
		Intents: []LockVMWALIntentV3{{Name: "owner", Value: lease.Value, ValueSHA256: hex.EncodeToString(digest[:])}},
	}
}

func LoadLockVMWALV3(path string) (LockVMWALV3, error) {
	payload, err := securefile.Read(path, MaxWALBytes)
	if err != nil {
		return LockVMWALV3{}, err
	}
	var wal LockVMWALV3
	if canonicaljson.DecodeStrict(payload, MaxWALBytes, &wal) != nil {
		return LockVMWALV3{}, fmt.Errorf("lock VM WAL is invalid")
	}
	canonical, err := canonicaljson.Marshal(wal)
	if err != nil || string(canonical) != string(payload) || validateLockVMWALV3(wal) != nil {
		return LockVMWALV3{}, fmt.Errorf("lock VM WAL is invalid")
	}
	return wal, nil
}

func writeLockVMWALV3(path string, wal LockVMWALV3, create bool) error {
	if err := validateLockVMWALV3(wal); err != nil {
		return err
	}
	payload, err := canonicaljson.Marshal(wal)
	if err != nil || len(payload) > MaxWALBytes {
		return fmt.Errorf("lock VM WAL is invalid or exceeds size bound")
	}
	if create {
		_, err = securefile.WriteNew(path, payload)
	} else {
		_, err = securefile.Replace(path, payload)
	}
	return err
}

func validateLockVMWALV3(wal LockVMWALV3) error {
	if wal.SchemaVersion != 3 || wal.Primitive != PrimitiveV3 || (wal.Kind != LockVMPreflightWALKindV3 && wal.Kind != LockVMAcquireWALKindV3) || !validOperationID(wal.OperationID) || !validRunID(wal.RunID) || wal.ReservedKey != ReservedKeyV3 || !wal.OriginalReservedKeyAbsent || !validIdentityV3(wal.Authority) || !validIdentityV3(wal.Target) || wal.Authority.Moref == wal.Target.Moref || wal.OriginalChangeVersion == "" {
		return fmt.Errorf("lock VM WAL is invalid")
	}
	expectedNames := []string{"owner"}
	if wal.Kind == LockVMPreflightWALKindV3 {
		expectedNames = []string{"preflight-a", "preflight-b"}
	}
	if len(wal.Intents) != len(expectedNames) {
		return fmt.Errorf("lock VM WAL intent count is invalid")
	}
	started, startedErr := time.Parse("20060102T150405Z", wal.StartedAt)
	deadline, deadlineErr := time.Parse("20060102T150405Z", wal.Deadline)
	if startedErr != nil || deadlineErr != nil || !deadline.After(started) || deadline.Sub(started) > 45*time.Second {
		return fmt.Errorf("lock VM WAL timing is invalid")
	}
	for index, intent := range wal.Intents {
		digest := sha256.Sum256([]byte(intent.Value))
		if intent.Name != expectedNames[index] || intent.ValueSHA256 != hex.EncodeToString(digest[:]) || validateLockOwnerValueV3(intent.Value, wal.Authority, wal.Target) != nil {
			return fmt.Errorf("lock VM WAL intent is invalid")
		}
		var owner LockOwnerValueV3
		if canonicaljson.DecodeStrict([]byte(intent.Value), MaxLockValueV3Bytes, &owner) != nil || owner.OperationID != wal.OperationID || owner.RunID != wal.RunID || owner.StartedAt != wal.StartedAt || owner.Deadline != wal.Deadline {
			return fmt.Errorf("lock VM WAL intent binding is invalid")
		}
		if wal.Kind == LockVMPreflightWALKindV3 && !strings.HasSuffix(owner.Actor, []string{"-a", "-b"}[index]) {
			return fmt.Errorf("lock VM WAL actor is invalid")
		}
		if wal.Kind == LockVMPreflightWALKindV3 && index == 1 {
			var first LockOwnerValueV3
			if canonicaljson.DecodeStrict([]byte(wal.Intents[0].Value), MaxLockValueV3Bytes, &first) != nil || strings.TrimSuffix(first.Actor, "-a") != strings.TrimSuffix(owner.Actor, "-b") {
				return fmt.Errorf("lock VM WAL actors are not bound")
			}
		}
	}
	if wal.Kind == LockVMPreflightWALKindV3 && wal.Intents[0].Value == wal.Intents[1].Value {
		return fmt.Errorf("lock VM WAL intents are not distinct")
	}
	validWinner := wal.Winner == "preflight-a" || wal.Winner == "preflight-b"
	if wal.Kind == LockVMAcquireWALKindV3 {
		validWinner = wal.Winner == "owner"
	}
	acquired := wal.AcquiredChangeVersion != "" && wal.AcquiredChangeVersion != wal.OriginalChangeVersion
	proofValid := false
	if acquired && validWinner {
		intent := wal.Intents[0]
		if wal.Kind == LockVMPreflightWALKindV3 && wal.Winner == "preflight-b" {
			intent = wal.Intents[1]
		}
		proof, proofErr := AcquisitionProofSHA256V3(wal.Authority, wal.Target, wal.OperationID, intent.ValueSHA256, wal.AcquiredChangeVersion)
		proofValid = proofErr == nil && wal.OwnerValueSHA256 == intent.ValueSHA256 && wal.AcquisitionProofSHA256 == proof
	}
	restored := wal.RestoredChangeVersion != "" && wal.RestoredChangeVersion != wal.OriginalChangeVersion && wal.RestoredChangeVersion != wal.AcquiredChangeVersion
	validFailure := wal.Failure != "" && len([]byte(wal.Failure)) <= MaxWALFailureBytes
	hasProof := wal.RestorationReservedKeyCount != nil || wal.RestorationAuthorityIdentityExact || wal.RestorationTargetIdentityExact
	switch wal.State {
	case WALIntent:
		if wal.Winner != "" || wal.AcquiredChangeVersion != "" || wal.OwnerValueSHA256 != "" || wal.AcquisitionProofSHA256 != "" || wal.RestoredChangeVersion != "" || wal.Failure != "" || hasProof {
			return fmt.Errorf("lock VM WAL intent state is invalid")
		}
	case WALAcquired:
		if !validWinner || !acquired || !proofValid || wal.RestoredChangeVersion != "" || wal.Failure != "" || hasProof {
			return fmt.Errorf("lock VM WAL acquired state is invalid")
		}
	case WALFailed:
		if wal.Winner != "" || wal.AcquiredChangeVersion != "" || wal.OwnerValueSHA256 != "" || wal.AcquisitionProofSHA256 != "" || wal.RestoredChangeVersion != "" || !validFailure || hasProof {
			return fmt.Errorf("lock VM WAL failed state is invalid")
		}
	case WALUncertain:
		if !validFailure || wal.RestoredChangeVersion != "" || (wal.Winner == "") != (wal.AcquiredChangeVersion == "") || wal.Winner != "" && (!validWinner || !acquired || !proofValid) || wal.Winner == "" && (wal.OwnerValueSHA256 != "" || wal.AcquisitionProofSHA256 != "") || hasProof {
			return fmt.Errorf("lock VM WAL uncertain state is invalid")
		}
	case WALResolved:
		if !validWinner || !acquired || !proofValid || !restored || wal.Failure != "" || wal.RestorationReservedKeyCount == nil || *wal.RestorationReservedKeyCount != 0 || !wal.RestorationAuthorityIdentityExact || !wal.RestorationTargetIdentityExact {
			return fmt.Errorf("lock VM WAL resolved state is invalid")
		}
	default:
		return fmt.Errorf("lock VM WAL state is invalid")
	}
	return nil
}

func setLockVMResolvedV3(wal *LockVMWALV3, lease LockVMLeaseV3, restored LockVMStateV3) {
	zero := 0
	wal.State = WALResolved
	wal.Winner = lease.Name
	wal.AcquiredChangeVersion = lease.ChangeVersion
	setLockVMAcquisitionProofV3(wal, lease)
	wal.RestoredChangeVersion = restored.ChangeVersion
	wal.RestorationReservedKeyCount = &zero
	wal.RestorationAuthorityIdentityExact = restored.Authority == lease.Authority
	wal.RestorationTargetIdentityExact = true
	wal.Failure = ""
}

func setLockVMAcquisitionProofV3(wal *LockVMWALV3, lease LockVMLeaseV3) {
	digest := sha256.Sum256([]byte(lease.Value))
	wal.OwnerValueSHA256 = hex.EncodeToString(digest[:])
	wal.AcquisitionProofSHA256, _ = AcquisitionProofSHA256V3(wal.Authority, wal.Target, wal.OperationID, wal.OwnerValueSHA256, lease.ChangeVersion)
}

func AcquisitionProofSHA256V3(authority, target Identity, operationID, ownerValueSHA256, acquiredVersion string) (string, error) {
	proof := struct {
		SchemaVersion         int      `json:"schema_version"`
		Primitive             string   `json:"primitive"`
		Authority             Identity `json:"lock_identity"`
		Target                Identity `json:"candidate_identity"`
		OperationID           string   `json:"operation_id"`
		OwnerValueSHA256      string   `json:"owner_value_sha256"`
		AcquiredChangeVersion string   `json:"acquired_change_version"`
	}{3, PrimitiveV3, authority, target, operationID, ownerValueSHA256, acquiredVersion}
	if !validIdentityV3(authority) || !validIdentityV3(target) || !validOperationID(operationID) || len(ownerValueSHA256) != sha256.Size*2 || acquiredVersion == "" {
		return "", fmt.Errorf("lock VM acquisition proof input is invalid")
	}
	payload, err := canonicaljson.Marshal(proof)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), nil
}
