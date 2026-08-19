package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/evidence"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/naming"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
)

func main() {
	if len(os.Args) != 2 {
		panic("evidence path required")
	}
	validated := time.Now().UTC().Add(-time.Minute).Format("20060102T150405Z")
	candidate, _ := naming.Parse("linux-rhel-10.2-candidate-20260803T120000Z-run-alpha-01")
	started, _ := time.Parse("20060102T150405Z", validated)
	cloneName, hostname, _ := naming.Clone(candidate, started, "a1b2c3d4")
	controlName, _, _ := naming.Control(cloneName, hostname)
	accounts := evidence.AccountChecks{BuildUsername: "packer", AnsibleUsername: "ansible", ValidationUsername: "template-validator", ValidationKeyOnly: true, ValidationPasswordLock: true, ValidationSudo: true, BuildLocked: true, BuildExpired: true, BuildNoLogin: true, BuildNoKeys: true, BuildNoSudo: true, AnsibleLocked: true, AnsibleExpired: true, AnsibleNoLogin: true, AnsibleNoKeys: true, AnsibleNoSudo: true}
	document := evidence.Document{
		SchemaVersion: 3, Candidate: "linux-rhel-10.2-candidate-20260803T120000Z-run-alpha-01", CandidateBuildTimestamp: "20260803T120000Z", RunID: "run-alpha-01", Golden: "linux-rhel-10.2-golden",
		ValidationClone: cloneName, ValidationType: "govmomi-disposable-clone-first-boot", NetworkMode: "dhcp", StartedAt: validated, ValidatedAt: validated,
		CandidateIdentity: evidence.Identity{Moref: "vm-101", BIOSUUID: "42000000-0000-0000-0000-000000000001", InstanceUUID: "50000000-0000-0000-0000-000000000001", Name: "linux-rhel-10.2-candidate-20260803T120000Z-run-alpha-01"},
		CloneIdentity:     evidence.Identity{Moref: "vm-201", BIOSUUID: "42000000-0000-0000-0000-000000000002", InstanceUUID: "50000000-0000-0000-0000-000000000002", Name: cloneName},
		Targets:           evidence.Targets{Datacenter: "datacenter-2", Folder: "group-v4", Datastore: "datastore-3", ResourcePool: "resgroup-6", Network: "network-5"}, ValidationKeyFingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", SSHHostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		Guest: evidence.Guest{CloudInitStatus: "done", CloudInitDatasource: "vmware", CloudInitVersion: "24.4", InstanceID: "validation-instance", Hostname: "rhel102-val-20260803t123000z-a1b2c3d4", VMToolsActive: true, ProviderIPv4: "192.0.2.10", GuestIPv4: "192.0.2.10", IPv4Agreement: true, SelectedMAC: "00:50:56:aa:bb:cc"}, Accounts: accounts,
		MachineIDValid: true, MachineIDHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", DBusMachineIDSymlink: true, SealAttestationSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", SealAttestationValid: true, Cleanup: "verified_absent",
		Timings: evidence.Timings{ConnectMS: 1, CloneMS: 1, BootMS: 1, SSHMS: 1, CleanupMS: 1, TotalMS: 5}, Checks: evidence.Checks{FirstBootCompleted: true, OperationalAccess: true, BuildCredentialsRejected: true},
	}
	document.CandidateIdentity.ChangeVersion = "1"
	document.CloneIdentity.ChangeVersion = "1"
	document.ControlCloneIdentity = evidence.Identity{Moref: "vm-202", BIOSUUID: "42000000-0000-0000-0000-000000000003", InstanceUUID: "50000000-0000-0000-0000-000000000003", Name: controlName, ChangeVersion: "1"}
	document.ControlMachineIDHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	document.MachineIDUnique = true
	authority := vmlock.Identity{Moref: "vm-100", Name: "packer-validation-lock-v3", BIOSUUID: "42000000-0000-0000-0000-000000000100", InstanceUUID: "50000000-0000-0000-0000-000000000100"}
	target := vmlock.Identity{Moref: "vm-101", Name: document.Candidate, BIOSUUID: document.CandidateIdentity.BIOSUUID, InstanceUUID: document.CandidateIdentity.InstanceUUID}
	operationID := "0123456789abcdef0123456789abcdef"
	deadlineTime, _ := time.Parse("20060102T150405Z", validated)
	deadline := deadlineTime.Add(45 * time.Second).Format("20060102T150405Z")
	targetPayload, _ := canonicaljson.Marshal(target)
	targetDigest := sha256.Sum256(targetPayload)
	owner := vmlock.LockOwnerValueV3{Actor: "validation", AuthorityMoref: authority.Moref, CandidateMoref: target.Moref, Deadline: deadline, OperationID: operationID, Primitive: vmlock.PrimitiveV3, RunID: document.RunID, SchemaVersion: 3, StartedAt: validated, TargetIdentitySHA256: hex.EncodeToString(targetDigest[:])}
	ownerPayload, _ := canonicaljson.Marshal(owner)
	ownerValue := strings.TrimSuffix(string(ownerPayload), "\n")
	ownerDigest := sha256.Sum256([]byte(ownerValue))
	ownerHash := hex.EncodeToString(ownerDigest[:])
	proof, _ := vmlock.AcquisitionProofSHA256V3(authority, target, operationID, ownerHash, "11")
	document.LockPrimitive = vmlock.PrimitiveV3
	document.LockAuthorityIdentity = evidence.LockIdentity{Moref: authority.Moref, Name: authority.Name, BIOSUUID: authority.BIOSUUID, InstanceUUID: authority.InstanceUUID}
	document.LockOperationID = operationID
	document.LockTargetIdentity = evidence.LockIdentity{Moref: target.Moref, Name: target.Name, BIOSUUID: target.BIOSUUID, InstanceUUID: target.InstanceUUID}
	document.LockAcquiredVersion = "11"
	document.AcquisitionProofSHA256 = proof
	document.ValidationLockWAL = filepath.Base(os.Args[1]) + ".lock-wal-v3.json"
	lease := vmlock.LockVMLeaseV3{Name: "owner", Authority: authority, Target: target, Value: ownerValue, OriginalChangeVersion: "10", ChangeVersion: "11"}
	wal := vmlock.NewLockVMAcquireWALV3(operationID, document.RunID, validated, deadline, lease)
	zero := 0
	wal.State, wal.Winner, wal.AcquiredChangeVersion, wal.OwnerValueSHA256, wal.AcquisitionProofSHA256, wal.RestoredChangeVersion = vmlock.WALResolved, "owner", "11", ownerHash, proof, "12"
	wal.RestorationReservedKeyCount, wal.RestorationAuthorityIdentityExact, wal.RestorationTargetIdentityExact = &zero, true, true
	if err := (vmlock.FileLockVMWALV3{Path: os.Args[1] + ".lock-wal-v3.json"}).CreateV3(wal); err != nil {
		panic(err)
	}
	bound, err := evidence.BindProviderMarker(document)
	if err != nil {
		panic(err)
	}
	if err := evidence.Write(os.Args[1], bound); err != nil {
		panic(err)
	}
	fmt.Println(bound.ProviderMarker.SHA256)
}
