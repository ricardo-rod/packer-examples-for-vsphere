package evidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/naming"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
)

const MaxBytes = 32 * 1024

type Identity struct {
	Moref         string `json:"moref"`
	BIOSUUID      string `json:"bios_uuid"`
	InstanceUUID  string `json:"instance_uuid"`
	Name          string `json:"name"`
	ChangeVersion string `json:"change_version"`
}

type LockIdentity struct {
	Moref        string `json:"moref"`
	BIOSUUID     string `json:"bios_uuid"`
	InstanceUUID string `json:"instance_uuid"`
	Name         string `json:"name"`
}

type Targets struct {
	Datacenter   string `json:"datacenter_moref"`
	Folder       string `json:"folder_moref"`
	Datastore    string `json:"datastore_moref"`
	ResourcePool string `json:"resource_pool_moref"`
	Network      string `json:"network_moref"`
}

type Guest struct {
	CloudInitStatus     string `json:"cloud_init_status"`
	CloudInitDatasource string `json:"cloud_init_datasource"`
	CloudInitVersion    string `json:"cloud_init_version"`
	InstanceID          string `json:"instance_id"`
	Hostname            string `json:"hostname"`
	VMToolsActive       bool   `json:"vmtools_active"`
	ProviderIPv4        string `json:"provider_ipv4"`
	GuestIPv4           string `json:"guest_ipv4"`
	IPv4Agreement       bool   `json:"ipv4_agreement"`
	SelectedMAC         string `json:"selected_nic_mac"`
}

type AccountChecks struct {
	BuildUsername          string `json:"build_username"`
	AnsibleUsername        string `json:"ansible_username"`
	ValidationUsername     string `json:"validation_username"`
	ValidationKeyOnly      bool   `json:"validation_key_only"`
	ValidationPasswordLock bool   `json:"validation_password_locked"`
	ValidationSudo         bool   `json:"validation_sudo"`
	BuildLocked            bool   `json:"build_locked"`
	BuildExpired           bool   `json:"build_expired"`
	BuildNoLogin           bool   `json:"build_nologin"`
	BuildNoKeys            bool   `json:"build_no_authorized_keys"`
	BuildNoSudo            bool   `json:"build_no_sudo"`
	AnsibleLocked          bool   `json:"ansible_locked"`
	AnsibleExpired         bool   `json:"ansible_expired"`
	AnsibleNoLogin         bool   `json:"ansible_nologin"`
	AnsibleNoKeys          bool   `json:"ansible_no_authorized_keys"`
	AnsibleNoSudo          bool   `json:"ansible_no_sudo"`
}

type Checks struct {
	FirstBootCompleted       bool `json:"first_boot_completed"`
	OperationalAccess        bool `json:"operational_access_confirmed"`
	BuildCredentialsRejected bool `json:"build_credentials_rejected"`
}

type Timings struct {
	ConnectMS int64 `json:"connect_ms"`
	CloneMS   int64 `json:"clone_ms"`
	BootMS    int64 `json:"boot_ms"`
	SSHMS     int64 `json:"ssh_ms"`
	CleanupMS int64 `json:"cleanup_ms"`
	TotalMS   int64 `json:"total_ms"`
}

type Document struct {
	SchemaVersion            int             `json:"schema_version"`
	Candidate                string          `json:"candidate"`
	CandidateBuildTimestamp  string          `json:"candidate_build_timestamp"`
	RunID                    string          `json:"run_id"`
	Golden                   string          `json:"golden"`
	ValidationClone          string          `json:"validation_clone"`
	ValidationType           string          `json:"validation_type"`
	NetworkMode              string          `json:"network_mode"`
	StartedAt                string          `json:"started_at"`
	ValidatedAt              string          `json:"validated_at"`
	CandidateIdentity        Identity        `json:"candidate_identity"`
	CloneIdentity            Identity        `json:"clone_identity"`
	ControlCloneIdentity     Identity        `json:"control_clone_identity"`
	Targets                  Targets         `json:"targets"`
	ValidationKeyFingerprint string          `json:"validation_key_fingerprint"`
	SSHHostKeyFingerprint    string          `json:"ssh_host_key_fingerprint"`
	Guest                    Guest           `json:"guest"`
	Accounts                 AccountChecks   `json:"accounts"`
	MachineIDValid           bool            `json:"machine_id_valid"`
	MachineIDHash            string          `json:"machine_id_sha256"`
	ControlMachineIDHash     string          `json:"control_machine_id_sha256"`
	MachineIDUnique          bool            `json:"machine_id_unique"`
	DBusMachineIDSymlink     bool            `json:"dbus_machine_id_symlink"`
	SealAttestationSHA256    string          `json:"seal_attestation_sha256"`
	SealAttestationValid     bool            `json:"seal_attestation_valid"`
	Cleanup                  string          `json:"cleanup"`
	Timings                  Timings         `json:"timings_ms"`
	Checks                   Checks          `json:"checks"`
	ProviderMarker           *ProviderMarker `json:"provider_marker,omitempty"`
	LockPrimitive            string          `json:"lock_primitive"`
	LockAuthorityIdentity    LockIdentity    `json:"lock_authority_identity"`
	LockOperationID          string          `json:"lock_operation_id"`
	LockTargetIdentity       LockIdentity    `json:"lock_target_identity"`
	LockAcquiredVersion      string          `json:"lock_acquired_version"`
	AcquisitionProofSHA256   string          `json:"acquisition_proof_sha256"`
	ValidationLockWAL        string          `json:"validation_lock_wal"`
}

type ProviderMarker struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	SHA256 string `json:"sha256"`
}

type markerValue struct {
	CandidateBIOSUUID      string `json:"candidate_bios_uuid"`
	CandidateInstanceUUID  string `json:"candidate_instance_uuid"`
	CandidateMoref         string `json:"candidate_moref"`
	EvidenceSHA256         string `json:"evidence_sha256"`
	RunID                  string `json:"run_id"`
	SchemaVersion          int    `json:"schema_version"`
	CandidateChangeVersion string `json:"candidate_change_version"`
}

const (
	EvidenceFieldName = "packer.validation.evidence.v3"
	MarkerKey         = EvidenceFieldName
)

func BindProviderMarker(document Document) (Document, error) {
	document.ProviderMarker = nil
	payload, err := canonicaljson.Marshal(document)
	if err != nil {
		return Document{}, err
	}
	digest := sha256.Sum256(payload)
	markerPayload, err := canonicaljson.Marshal(markerValue{CandidateBIOSUUID: document.CandidateIdentity.BIOSUUID, CandidateInstanceUUID: document.CandidateIdentity.InstanceUUID, CandidateMoref: document.CandidateIdentity.Moref, CandidateChangeVersion: document.CandidateIdentity.ChangeVersion, EvidenceSHA256: hex.EncodeToString(digest[:]), RunID: document.RunID, SchemaVersion: 3})
	if err != nil {
		return Document{}, err
	}
	markerPayload = bytes.TrimSuffix(markerPayload, []byte{'\n'})
	markerDigest := sha256.Sum256(markerPayload)
	document.ProviderMarker = &ProviderMarker{Key: MarkerKey, Value: string(markerPayload), SHA256: hex.EncodeToString(markerDigest[:])}
	return document, nil
}

func (d Document) Validate() error {
	vmMoref := regexp.MustCompile(`^vm-[0-9]+$`)
	uuid := regexp.MustCompile(`^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$`)
	fingerprint := regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	hash := regexp.MustCompile(`^[a-f0-9]{64}$`)
	changeVersion := regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	if d.SchemaVersion != 3 || d.ValidationType != "govmomi-disposable-clone-first-boot" || d.NetworkMode != "dhcp" || d.Cleanup != "verified_absent" {
		return fmt.Errorf("evidence contract is incomplete")
	}
	candidate, err := naming.Parse(d.Candidate)
	if err != nil || candidate.Timestamp != d.CandidateBuildTimestamp || candidate.RunID != d.RunID || candidate.Golden != d.Golden {
		return fmt.Errorf("candidate evidence binding is invalid")
	}
	if d.LockPrimitive != "dedicated-lock-vm-extra-config-v3" || !vmMoref.MatchString(d.LockAuthorityIdentity.Moref) || !vmMoref.MatchString(d.LockTargetIdentity.Moref) || d.LockAuthorityIdentity.Moref == d.LockTargetIdentity.Moref || d.LockTargetIdentity.Moref != d.CandidateIdentity.Moref || d.LockTargetIdentity.Name != d.CandidateIdentity.Name || d.LockTargetIdentity.BIOSUUID != d.CandidateIdentity.BIOSUUID || d.LockTargetIdentity.InstanceUUID != d.CandidateIdentity.InstanceUUID || !uuid.MatchString(d.LockAuthorityIdentity.BIOSUUID) || !uuid.MatchString(d.LockAuthorityIdentity.InstanceUUID) || d.LockAuthorityIdentity.Name == "" || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(d.LockOperationID) || !changeVersion.MatchString(d.LockAcquiredVersion) || !hash.MatchString(d.AcquisitionProofSHA256) || !regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}\.lock-wal-v3\.json$`).MatchString(d.ValidationLockWAL) {
		return fmt.Errorf("lock acquisition evidence is invalid")
	}
	if d.CandidateIdentity.Name != d.Candidate || d.CloneIdentity.Name != d.ValidationClone || naming.VerifyClones(d.Candidate, d.StartedAt, d.ValidationClone, d.ControlCloneIdentity.Name) != nil || d.CandidateIdentity.Moref == d.CloneIdentity.Moref || d.CandidateIdentity.Moref == d.ControlCloneIdentity.Moref || d.CloneIdentity.Moref == d.ControlCloneIdentity.Moref || !vmMoref.MatchString(d.CandidateIdentity.Moref) || !vmMoref.MatchString(d.CloneIdentity.Moref) || !vmMoref.MatchString(d.ControlCloneIdentity.Moref) || !uuid.MatchString(d.CandidateIdentity.BIOSUUID) || !uuid.MatchString(d.CandidateIdentity.InstanceUUID) || !uuid.MatchString(d.CloneIdentity.BIOSUUID) || !uuid.MatchString(d.CloneIdentity.InstanceUUID) || !uuid.MatchString(d.ControlCloneIdentity.BIOSUUID) || !uuid.MatchString(d.ControlCloneIdentity.InstanceUUID) || !changeVersion.MatchString(d.CandidateIdentity.ChangeVersion) || !changeVersion.MatchString(d.CloneIdentity.ChangeVersion) || !changeVersion.MatchString(d.ControlCloneIdentity.ChangeVersion) || !fingerprint.MatchString(d.ValidationKeyFingerprint) || !fingerprint.MatchString(d.SSHHostKeyFingerprint) || !hash.MatchString(d.MachineIDHash) || !hash.MatchString(d.SealAttestationSHA256) {
		return fmt.Errorf("evidence identity is invalid")
	}
	for _, target := range []string{d.Targets.Datacenter, d.Targets.Folder, d.Targets.Datastore, d.Targets.ResourcePool, d.Targets.Network} {
		if !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*[0-9]$`).MatchString(target) {
			return fmt.Errorf("evidence target identity is invalid")
		}
	}
	if !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(d.Guest.Hostname) || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`).MatchString(d.Guest.InstanceID) {
		return fmt.Errorf("guest identity evidence is invalid")
	}
	if !d.Guest.IPv4Agreement || d.Guest.ProviderIPv4 == "" || d.Guest.ProviderIPv4 != d.Guest.GuestIPv4 || d.Guest.CloudInitStatus != "done" || d.Guest.CloudInitDatasource != "vmware" || !d.Guest.VMToolsActive {
		return fmt.Errorf("guest validation is incomplete")
	}
	if _, err := net.ParseMAC(d.Guest.SelectedMAC); err != nil {
		return fmt.Errorf("selected NIC MAC is invalid")
	}
	ip := net.ParseIP(d.Guest.ProviderIPv4)
	if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return fmt.Errorf("guest IPv4 evidence is invalid")
	}
	var cloudMajor, cloudMinor int
	if _, err := fmt.Sscanf(d.Guest.CloudInitVersion, "%d.%d", &cloudMajor, &cloudMinor); err != nil || cloudMajor < 21 || (cloudMajor == 21 && cloudMinor < 3) {
		return fmt.Errorf("cloud-init evidence is below version 21.3")
	}
	accountValues := []bool{d.Accounts.ValidationKeyOnly, d.Accounts.ValidationPasswordLock, d.Accounts.ValidationSudo, d.Accounts.BuildLocked, d.Accounts.BuildExpired, d.Accounts.BuildNoLogin, d.Accounts.BuildNoKeys, d.Accounts.BuildNoSudo, d.Accounts.AnsibleLocked, d.Accounts.AnsibleExpired, d.Accounts.AnsibleNoLogin, d.Accounts.AnsibleNoKeys, d.Accounts.AnsibleNoSudo}
	for _, value := range accountValues {
		if !value {
			return fmt.Errorf("account sealing evidence is incomplete")
		}
	}
	usernamePattern := regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,30}\$?$`)
	if !usernamePattern.MatchString(d.Accounts.BuildUsername) || !usernamePattern.MatchString(d.Accounts.AnsibleUsername) || !usernamePattern.MatchString(d.Accounts.ValidationUsername) || len(map[string]bool{d.Accounts.BuildUsername: true, d.Accounts.AnsibleUsername: true, d.Accounts.ValidationUsername: true}) != 3 {
		return fmt.Errorf("account names are invalid")
	}
	if !d.MachineIDValid || !d.MachineIDUnique || d.MachineIDHash == d.ControlMachineIDHash || !hash.MatchString(d.ControlMachineIDHash) || !d.DBusMachineIDSymlink || !d.SealAttestationValid || !d.Checks.FirstBootCompleted || !d.Checks.OperationalAccess || !d.Checks.BuildCredentialsRejected {
		return fmt.Errorf("promotion checks are incomplete")
	}
	started, err := time.Parse("20060102T150405Z", d.StartedAt)
	if err != nil {
		return fmt.Errorf("started timestamp is invalid")
	}
	validated, err := time.Parse("20060102T150405Z", d.ValidatedAt)
	if err != nil || validated.Before(started) {
		return fmt.Errorf("validated timestamp is invalid")
	}
	built, err := time.Parse("20060102T150405Z", d.CandidateBuildTimestamp)
	if err != nil || !started.After(built) {
		return fmt.Errorf("candidate timestamp binding is invalid")
	}
	if d.Timings.TotalMS < 0 || d.Timings.TotalMS > 3_600_000 {
		return fmt.Errorf("total timing evidence is invalid")
	}
	for _, timing := range []int64{d.Timings.ConnectMS, d.Timings.CloneMS, d.Timings.BootMS, d.Timings.SSHMS, d.Timings.CleanupMS} {
		if timing < 0 || timing > d.Timings.TotalMS || timing > 3_600_000 {
			return fmt.Errorf("timing evidence is invalid")
		}
	}
	if d.ProviderMarker == nil || d.ProviderMarker.Key != MarkerKey || !hash.MatchString(d.ProviderMarker.SHA256) {
		return fmt.Errorf("provider marker is invalid")
	}
	markerDigest := sha256.Sum256([]byte(d.ProviderMarker.Value))
	if hex.EncodeToString(markerDigest[:]) != d.ProviderMarker.SHA256 {
		return fmt.Errorf("provider marker hash mismatch")
	}
	var marker markerValue
	if err := canonicaljson.DecodeStrict([]byte(d.ProviderMarker.Value), 2048, &marker); err != nil {
		return err
	}
	withoutMarker := d
	withoutMarker.ProviderMarker = nil
	payload, err := canonicaljson.Marshal(withoutMarker)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if marker.SchemaVersion != 3 || marker.CandidateMoref != d.CandidateIdentity.Moref || marker.CandidateBIOSUUID != d.CandidateIdentity.BIOSUUID || marker.CandidateInstanceUUID != d.CandidateIdentity.InstanceUUID || marker.CandidateChangeVersion != d.CandidateIdentity.ChangeVersion || marker.RunID != d.RunID || marker.EvidenceSHA256 != hex.EncodeToString(digest[:]) {
		return fmt.Errorf("provider marker binding mismatch")
	}
	return nil
}

func Write(path string, document Document) error {
	return write(path, document, securefile.Hooks{})
}

func write(path string, document Document, hooks securefile.Hooks) error {
	if err := document.Validate(); err != nil {
		return err
	}
	payload, err := canonicaljson.Marshal(document)
	if err != nil {
		return err
	}
	if len(payload) > MaxBytes {
		return fmt.Errorf("evidence exceeds size bound")
	}
	_, err = securefile.WriteNewWithHooks(path, payload, hooks)
	return err
}
