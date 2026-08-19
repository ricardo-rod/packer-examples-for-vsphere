package evidence

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/naming"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
	"golang.org/x/sys/unix"
)

func validDocument() Document {
	candidateName := "linux-rhel-10.2-candidate-20260809T115900Z-run"
	candidate, _ := naming.Parse(candidateName)
	cloneName, hostname, _ := naming.Clone(candidate, time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC), "a1b2c3d4")
	controlName, _, _ := naming.Control(cloneName, hostname)
	identity := Identity{Moref: "vm-101", BIOSUUID: "42000000-0000-0000-0000-000000000001", InstanceUUID: "50000000-0000-0000-0000-000000000001", Name: candidateName, ChangeVersion: "1"}
	accounts := AccountChecks{BuildUsername: "packer", AnsibleUsername: "ansible", ValidationUsername: "validator", ValidationKeyOnly: true, ValidationPasswordLock: true, ValidationSudo: true, BuildLocked: true, BuildExpired: true, BuildNoLogin: true, BuildNoKeys: true, BuildNoSudo: true, AnsibleLocked: true, AnsibleExpired: true, AnsibleNoLogin: true, AnsibleNoKeys: true, AnsibleNoSudo: true}
	document := Document{SchemaVersion: 3, Candidate: candidateName, CandidateBuildTimestamp: "20260809T115900Z", RunID: "run", Golden: naming.Golden, ValidationClone: cloneName, ValidationType: "govmomi-disposable-clone-first-boot", NetworkMode: "dhcp", Cleanup: "verified_absent", StartedAt: "20260809T120000Z", ValidatedAt: "20260809T120100Z", CandidateIdentity: identity, CloneIdentity: Identity{Moref: "vm-102", BIOSUUID: "42000000-0000-0000-0000-000000000002", InstanceUUID: "50000000-0000-0000-0000-000000000002", Name: cloneName, ChangeVersion: "2"}, Targets: Targets{Datacenter: "datacenter-1", Folder: "group-v2", Datastore: "datastore-3", ResourcePool: "resgroup-4", Network: "network-5"}, ValidationKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", SSHHostKeyFingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", Guest: Guest{CloudInitStatus: "done", CloudInitDatasource: "vmware", CloudInitVersion: "24.4", InstanceID: "instance-1", Hostname: "host-1", VMToolsActive: true, ProviderIPv4: "192.0.2.1", GuestIPv4: "192.0.2.1", IPv4Agreement: true, SelectedMAC: "00:50:56:aa:bb:cc"}, Accounts: accounts, MachineIDValid: true, MachineIDHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", DBusMachineIDSymlink: true, SealAttestationValid: true, SealAttestationSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Timings: Timings{TotalMS: 100}, Checks: Checks{FirstBootCompleted: true, OperationalAccess: true, BuildCredentialsRejected: true}, LockPrimitive: "dedicated-lock-vm-extra-config-v3", LockAuthorityIdentity: LockIdentity{Moref: "vm-100", BIOSUUID: "42000000-0000-0000-0000-000000000100", InstanceUUID: "50000000-0000-0000-0000-000000000100", Name: "packer-validation-lock-v3"}, LockOperationID: "0123456789abcdef0123456789abcdef", LockTargetIdentity: LockIdentity{Moref: identity.Moref, BIOSUUID: identity.BIOSUUID, InstanceUUID: identity.InstanceUUID, Name: identity.Name}, LockAcquiredVersion: "101", AcquisitionProofSHA256: strings.Repeat("d", 64), ValidationLockWAL: "evidence.json.lock-wal-v3.json"}
	document.ControlCloneIdentity = Identity{Moref: "vm-103", BIOSUUID: "42000000-0000-0000-0000-000000000003", InstanceUUID: "50000000-0000-0000-0000-000000000003", Name: controlName, ChangeVersion: "3"}
	document.ControlMachineIDHash = strings.Repeat("c", 64)
	document.MachineIDUnique = true
	bound, err := BindProviderMarker(document)
	if err != nil {
		panic(err)
	}
	return bound
}

func TestWriteReportsCommittedDurabilityUncertain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.json")
	err := write(path, validDocument(), securefile.Hooks{SyncDirectory: func(int) error { return unix.EIO }})
	var uncertain *securefile.CommitUncertainError
	if !errors.As(err, &uncertain) {
		t.Fatalf("error = %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("committed evidence was incorrectly claimed absent")
	}
}

func TestWriteCanonicalOwnerOnly(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "evidence.json")
	if err := Write(path, validDocument()); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	payload, _ := os.ReadFile(path)
	if payload[len(payload)-1] != '\n' || len(payload) > MaxBytes {
		t.Fatal("evidence is not bounded canonical JSON")
	}
	if err := Write(path, validDocument()); err == nil {
		t.Fatal("Write() replaced evidence")
	}
}

func TestValidateRequiresCleanup(t *testing.T) {
	document := validDocument()
	document.Cleanup = "unverified"
	if err := document.Validate(); err == nil {
		t.Fatal("Validate() accepted unverified cleanup")
	}
}

func TestValidateRejectsCloneBindingTampering(t *testing.T) {
	for _, mutate := range []func(*Document){
		func(document *Document) {
			document.Candidate = strings.Replace(document.Candidate, "-run", "-other", 1)
			document.CandidateIdentity.Name = document.Candidate
			document.LockTargetIdentity.Name = document.Candidate
		},
		func(document *Document) { document.StartedAt = "20260809T120001Z" },
		func(document *Document) {
			document.ValidationClone = "r102-v-" + strings.Repeat("a", 40) + "-20260809t120000z-a1b2c3d4"
			document.CloneIdentity.Name = document.ValidationClone
		},
		func(document *Document) { document.ControlCloneIdentity.Name = document.ValidationClone + "x" },
	} {
		document := validDocument()
		mutate(&document)
		if err := document.Validate(); err == nil {
			t.Fatal("Validate() accepted tampered clone binding")
		}
	}
}
