package cleanup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vsphere"
)

func Execute(parent context.Context, provider vsphere.Provider, moref string) error {
	base := context.WithoutCancel(parent)
	powerCtx, powerCancel := context.WithTimeout(base, 15*time.Second)
	powerErr := provider.PowerOff(powerCtx, moref)
	powerCancel()
	destroyCtx, destroyCancel := context.WithTimeout(base, 15*time.Second)
	destroyErr := provider.Destroy(destroyCtx, moref)
	destroyCancel()
	verifyCtx, verifyCancel := context.WithTimeout(base, 15*time.Second)
	absent, err := provider.Absent(verifyCtx, moref)
	verifyCancel()
	if err == nil && absent {
		return nil
	}
	if err != nil {
		return fmt.Errorf("verify exact clone absence after power error %v and destroy error %v: %w", powerErr, destroyErr, err)
	}
	return fmt.Errorf("exact clone remains after power error %v and destroy error %v", powerErr, destroyErr)
}

type Recovery struct {
	CloneMoref     string          `json:"clone_moref,omitempty"`
	CloneName      string          `json:"clone_name"`
	FolderMoref    string          `json:"folder_moref"`
	CandidateMoref string          `json:"candidate_moref"`
	TaskMoref      string          `json:"task_moref,omitempty"`
	Status         string          `json:"status"`
	Marker         *MarkerRecovery `json:"marker_recovery,omitempty"`
	Lock           *LockRecovery   `json:"lock_recovery,omitempty"`
}

type LockRecovery struct {
	AuthorityMoref         string `json:"lock_authority_moref"`
	AuthorityName          string `json:"lock_authority_name"`
	TargetMoref            string `json:"target_moref"`
	WALPath                string `json:"wal_path"`
	WALBasename            string `json:"wal_basename"`
	OperationID            string `json:"operation_id"`
	OwnerValueSHA256       string `json:"owner_value_sha256"`
	AcquisitionProofSHA256 string `json:"acquisition_proof_sha256"`
	ProviderState          string `json:"provider_state"`
}

type MarkerRecovery struct {
	EvidenceFieldKey       string `json:"evidence_field_key"`
	PreviousValue          string `json:"previous_marker_value"`
	PreviousSHA256         string `json:"previous_marker_sha256"`
	OwnedValue             string `json:"owned_marker_value"`
	OwnedSHA256            string `json:"owned_marker_sha256"`
	CandidateMoref         string `json:"candidate_moref"`
	CandidateBIOSUUID      string `json:"candidate_bios_uuid"`
	CandidateInstanceUUID  string `json:"candidate_instance_uuid"`
	CandidateChangeVersion string `json:"candidate_change_version"`
	RunID                  string `json:"run_id"`
	FailurePhase           string `json:"failure_phase"`
}

func NewMarkerRecovery(key, previous, owned, moref, biosUUID, instanceUUID, changeVersion, runID, phase string) *MarkerRecovery {
	previousDigest := sha256.Sum256([]byte(previous))
	ownedDigest := sha256.Sum256([]byte(owned))
	return &MarkerRecovery{EvidenceFieldKey: key, PreviousValue: previous, PreviousSHA256: hex.EncodeToString(previousDigest[:]), OwnedValue: owned, OwnedSHA256: hex.EncodeToString(ownedDigest[:]), CandidateMoref: moref, CandidateBIOSUUID: biosUUID, CandidateInstanceUUID: instanceUUID, CandidateChangeVersion: changeVersion, RunID: runID, FailurePhase: phase}
}

func WriteRecovery(evidencePath string, recovery Recovery) error {
	path := evidencePath + ".cleanup-recovery.json"
	payload, err := canonicaljson.Marshal(recovery)
	if err != nil || len(payload) > 16*1024 {
		return fmt.Errorf("recovery record is invalid or exceeds size bound")
	}
	_, err = securefile.WriteNew(path, payload)
	return err
}
