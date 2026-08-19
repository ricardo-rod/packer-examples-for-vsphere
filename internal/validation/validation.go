package validation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/cleanup"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/config"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/evidence"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/guestcheck"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/guestinfo"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/naming"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vsphere"
	"golang.org/x/crypto/ssh"
)

const validationUser = "template-validator"

type Options struct {
	Candidate    naming.Candidate
	Profile      config.Profile
	Network      string
	EvidenceFile string
	NICLabel     string
	Timeout      time.Duration
	Now          func() time.Time
	Nonce        string
}

type SSHRunner interface {
	Run(context.Context, string, []byte) (guestcheck.Result, error)
	HostKeyFingerprint() string
	SetSigner(ssh.Signer)
	ResetHostKey()
}

type Runner struct {
	Provider      vsphere.Provider
	SSH           SSHRunner
	WriteEvidence func(string, evidence.Document) error
}

func (r Runner) Run(ctx context.Context, options Options) (document evidence.Document, runErr error) {
	now := options.Now
	if now == nil {
		now = time.Now
	}
	started := now().UTC()
	wallStart := time.Now()
	built, err := time.Parse("20060102T150405Z", options.Candidate.Timestamp)
	if err != nil || !started.After(built) {
		return evidence.Document{}, fmt.Errorf("validation must start after the candidate build timestamp")
	}
	cloneName, hostname, err := naming.Clone(options.Candidate, started, options.Nonce)
	if err != nil {
		return evidence.Document{}, err
	}
	if err := r.Provider.EnsureNameAvailable(ctx, cloneName); err != nil {
		return evidence.Document{}, err
	}
	candidateStart := time.Now()
	candidateIdentity, err := r.Provider.ResolveCandidate(ctx, options.Candidate.Name)
	if err != nil {
		return evidence.Document{}, err
	}
	lockAuthority, err := r.Provider.ResolveLockAuthority(ctx, options.Profile.ValidationLockVM)
	if err != nil {
		return evidence.Document{}, err
	}
	lockTarget := vmlock.Identity{Moref: candidateIdentity.Moref, Name: candidateIdentity.Name, BIOSUUID: candidateIdentity.BIOSUUID, InstanceUUID: candidateIdentity.InstanceUUID}
	operationBytes := make([]byte, 16)
	if _, err := rand.Read(operationBytes); err != nil {
		return evidence.Document{}, fmt.Errorf("generate lock operation ID: %w", err)
	}
	operationID := hex.EncodeToString(operationBytes)
	lockWALPath := options.EvidenceFile + ".lock-wal-v3.json"
	walStore := vmlock.FileLockVMWALV3{Path: lockWALPath}
	acquisitionDeadline := started.Add(45 * time.Second)
	lockStatus, err := vmlock.AcquireLockVMV3(ctx, r.Provider, lockAuthority, lockTarget, operationID, options.Candidate.RunID, "validation", started, acquisitionDeadline.Format("20060102T150405Z"), walStore)
	if err != nil {
		return evidence.Document{}, fmt.Errorf("lock_recovery_required: %w", err)
	}
	binding := vmlock.LockVMBindingV3{Authority: lockAuthority, Target: lockTarget, OperationID: operationID, OwnerValueSHA256: lockStatus.OwnerValueSHA256, AcquisitionProofSHA256: lockStatus.AcquisitionProofSHA256}
	markerAttempted := false
	previousMarker := ""
	markerValue := ""
	markerPhase := "marker_set"
	recoveryRequired := false
	evidencePublished := false
	recovery := cleanup.Recovery{CandidateMoref: candidateIdentity.Moref, Status: "validation_recovery_required", Lock: &cleanup.LockRecovery{AuthorityMoref: lockAuthority.Moref, AuthorityName: lockAuthority.Name, TargetMoref: lockTarget.Moref, WALPath: lockWALPath, WALBasename: filepath.Base(lockWALPath), OperationID: operationID, OwnerValueSHA256: lockStatus.OwnerValueSHA256, AcquisitionProofSHA256: lockStatus.AcquisitionProofSHA256, ProviderState: "acquired"}}
	defer func() {
		if runErr != nil && markerAttempted && !evidencePublished {
			recovery.Marker = markerRecovery(document, candidateIdentity, previousMarker, markerValue, options.Candidate.RunID, markerPhase)
			recoveryRequired = true
			if err := restoreProviderMarker(r.Provider, candidateIdentity.Moref, markerValue, previousMarker); err != nil {
				runErr = fmt.Errorf("marker_recovery_required: %w", runErr)
			}
		}
		releaseCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		released, releaseErr := vmlock.ReleaseOwnedLockVMV3(releaseCtx, r.Provider, walStore, binding, time.Now().Add(45*time.Second))
		cancel()
		if releaseErr != nil {
			recovery.Lock.ProviderState = released.State
			recoveryRequired = true
			if runErr == nil {
				runErr = fmt.Errorf("lock_recovery_required: lock VM release failed")
			}
		} else {
			recovery.Lock.ProviderState = released.State
		}
		if recoveryRequired {
			if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recovery); recoveryErr != nil {
				runErr = fmt.Errorf("recovery record failed: %w", runErr)
			}
		}
	}()
	targets, err := r.Provider.ResolveTargets(ctx, options.Network)
	if err != nil {
		return evidence.Document{}, err
	}
	connectMS := time.Since(candidateStart).Milliseconds()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return evidence.Document{}, fmt.Errorf("generate validation key: %w", err)
	}
	defer zero(private)
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return evidence.Document{}, err
	}
	r.SSH.SetSigner(signer)
	keyFingerprint := ssh.FingerprintSHA256(signer.PublicKey())
	publicKey := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	cloneStart := time.Now()
	clone, err := r.Provider.ClonePoweredOff(ctx, candidateIdentity.Moref, cloneName, options.NICLabel)
	if err != nil {
		if clone.Identity.Moref != "" {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			cleanupErr := cleanup.Execute(cleanupCtx, r.Provider, clone.Identity.Moref)
			cleanupCancel()
			if cleanupErr != nil {
				if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(clone, cloneName)); recoveryErr != nil {
					return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed: %w", cleanupErr)
				}
				return evidence.Document{}, fmt.Errorf("cleanup_unverified: %w", cleanupErr)
			}
		}
		if clone.OutcomeUnknown {
			if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(clone, cloneName)); recoveryErr != nil {
				return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed")
			}
			return evidence.Document{}, fmt.Errorf("cleanup_unverified: clone task outcome is unknown")
		}
		if clone.Identity.Moref == "" && clone.TaskMoref != "" {
			if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(clone, cloneName)); recoveryErr != nil {
				return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed")
			}
			return evidence.Document{}, fmt.Errorf("cleanup_unverified: clone task returned no exact VM reference")
		}
		return evidence.Document{}, err
	}
	cloneMS := time.Since(cloneStart).Milliseconds()
	var result guestcheck.Result
	var providerIP string
	var operationErr error
	bootStart := time.Now()
	entries, buildErr := guestinfo.Build("validation-"+options.Candidate.Timestamp+"-"+options.Nonce, hostname, clone.MAC, validationUser, publicKey, keyFingerprint, options.Profile.BuildUsername, options.Profile.AnsibleUsername)
	if buildErr != nil {
		operationErr = buildErr
	} else if err := r.Provider.Configure(ctx, clone.Identity.Moref, clone.MAC, entries, options.NICLabel); err != nil {
		operationErr = err
	} else if err := r.Provider.PowerOn(ctx, clone.Identity.Moref); err != nil {
		operationErr = err
	} else if providerIP, err = r.Provider.WaitIPv4(ctx, clone.Identity.Moref, clone.MAC); err != nil {
		operationErr = err
	}
	bootMS := time.Since(bootStart).Milliseconds()
	sshStart := time.Now()
	instanceID := "validation-" + options.Candidate.Timestamp + "-" + options.Nonce
	if operationErr == nil {
		script := guestcheck.Script()
		address := net.JoinHostPort(providerIP, "22")
		result, operationErr = r.SSH.Run(ctx, address, script)
		if operationErr == nil {
			operationErr = result.Validate(instanceID, hostname, providerIP, clone.MAC, keyFingerprint)
		}
	}
	sshMS := time.Since(sshStart).Milliseconds()
	cleanupStart := time.Now()
	cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	cleanupErr := cleanup.Execute(cleanupCtx, r.Provider, clone.Identity.Moref)
	cleanupCancel()
	cleanupMS := time.Since(cleanupStart).Milliseconds()
	if cleanupErr != nil {
		recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(clone, cloneName))
		if recoveryErr != nil {
			return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed: %w", cleanupErr)
		}
		return evidence.Document{}, fmt.Errorf("cleanup_unverified: %w", cleanupErr)
	}
	if operationErr != nil {
		return evidence.Document{}, operationErr
	}
	controlNonce := options.Nonce + "c"
	controlName, controlHostname, err := naming.Control(cloneName, hostname)
	if err != nil {
		return evidence.Document{}, err
	}
	if err := r.Provider.EnsureNameAvailable(ctx, controlName); err != nil {
		return evidence.Document{}, err
	}
	r.SSH.ResetHostKey()
	control, err := r.Provider.ClonePoweredOff(ctx, candidateIdentity.Moref, controlName, options.NICLabel)
	if err != nil {
		if control.Identity.Moref != "" {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			cleanupErr := cleanup.Execute(cleanupCtx, r.Provider, control.Identity.Moref)
			cleanupCancel()
			if cleanupErr != nil {
				if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(control, controlName)); recoveryErr != nil {
					return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed: %w", cleanupErr)
				}
				return evidence.Document{}, fmt.Errorf("cleanup_unverified: %w", cleanupErr)
			}
		}
		if control.OutcomeUnknown {
			if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(control, controlName)); recoveryErr != nil {
				return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed")
			}
			return evidence.Document{}, fmt.Errorf("cleanup_unverified: control clone task outcome is unknown")
		}
		if control.Identity.Moref == "" && control.TaskMoref != "" {
			if recoveryErr := cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(control, controlName)); recoveryErr != nil {
				return evidence.Document{}, fmt.Errorf("cleanup_unverified and recovery record failed")
			}
			return evidence.Document{}, fmt.Errorf("cleanup_unverified: control clone task returned no exact VM reference")
		}
		return evidence.Document{}, err
	}
	controlInstance := "validation-" + options.Candidate.Timestamp + "-" + controlNonce
	controlEntries, err := guestinfo.Build(controlInstance, controlHostname, control.MAC, validationUser, publicKey, keyFingerprint, options.Profile.BuildUsername, options.Profile.AnsibleUsername)
	if err == nil {
		err = r.Provider.Configure(ctx, control.Identity.Moref, control.MAC, controlEntries, options.NICLabel)
	}
	if err == nil {
		err = r.Provider.PowerOn(ctx, control.Identity.Moref)
	}
	controlIP := ""
	if err == nil {
		controlIP, err = r.Provider.WaitIPv4(ctx, control.Identity.Moref, control.MAC)
	}
	var controlResult guestcheck.Result
	if err == nil {
		controlResult, err = r.SSH.Run(ctx, net.JoinHostPort(controlIP, "22"), guestcheck.Script())
	}
	if err == nil {
		err = controlResult.Validate(controlInstance, controlHostname, controlIP, control.MAC, keyFingerprint)
	}
	controlCleanupCtx, controlCleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	controlCleanup := cleanup.Execute(controlCleanupCtx, r.Provider, control.Identity.Moref)
	controlCleanupCancel()
	if controlCleanup != nil {
		_ = cleanup.WriteRecovery(options.EvidenceFile, recoveryFor(control, controlName))
		return evidence.Document{}, fmt.Errorf("cleanup_unverified: %w", controlCleanup)
	}
	if err != nil {
		return evidence.Document{}, err
	}
	if result.MachineIDHash == controlResult.MachineIDHash {
		return evidence.Document{}, fmt.Errorf("machine-id hashes are not unique")
	}
	currentCandidateIdentity, err := r.Provider.ResolveCandidate(ctx, options.Candidate.Name)
	if err != nil || currentCandidateIdentity != candidateIdentity {
		return evidence.Document{}, fmt.Errorf("candidate identity changed during validation")
	}
	validated := now().UTC()
	accounts := evidence.AccountChecks{
		BuildUsername: options.Profile.BuildUsername, AnsibleUsername: options.Profile.AnsibleUsername, ValidationUsername: validationUser,
		ValidationKeyOnly: true, ValidationPasswordLock: result.ValidationPasswordLock, ValidationSudo: result.ValidationSudo,
		BuildLocked: result.Build.Locked, BuildExpired: result.Build.Expired, BuildNoLogin: result.Build.NoLogin, BuildNoKeys: result.Build.NoKeys, BuildNoSudo: result.Build.NoSudo,
		AnsibleLocked: result.Ansible.Locked, AnsibleExpired: result.Ansible.Expired, AnsibleNoLogin: result.Ansible.NoLogin, AnsibleNoKeys: result.Ansible.NoKeys, AnsibleNoSudo: result.Ansible.NoSudo,
	}
	document = evidence.Document{
		SchemaVersion: 3, Candidate: options.Candidate.Name, CandidateBuildTimestamp: options.Candidate.Timestamp, RunID: options.Candidate.RunID, Golden: options.Candidate.Golden,
		ValidationClone: cloneName, ValidationType: "govmomi-disposable-clone-first-boot", NetworkMode: "dhcp", StartedAt: started.Format("20060102T150405Z"), ValidatedAt: validated.Format("20060102T150405Z"),
		CandidateIdentity: candidateIdentity, CloneIdentity: clone.Identity, ControlCloneIdentity: control.Identity, Targets: targets, ValidationKeyFingerprint: keyFingerprint,
		Guest:    evidence.Guest{CloudInitStatus: result.CloudInitStatus, CloudInitDatasource: result.CloudID, CloudInitVersion: result.CloudInitVersion, InstanceID: result.InstanceID, Hostname: result.Hostname, VMToolsActive: result.VMToolsActive, ProviderIPv4: providerIP, GuestIPv4: result.GuestIPv4, IPv4Agreement: providerIP == result.GuestIPv4, SelectedMAC: result.SelectedMAC},
		Accounts: accounts, MachineIDValid: result.MachineIDValid, MachineIDHash: result.MachineIDHash, ControlMachineIDHash: controlResult.MachineIDHash, MachineIDUnique: true, DBusMachineIDSymlink: result.DBusMachineIDSymlink, SealAttestationSHA256: result.SealAttestationHash, SealAttestationValid: result.SealAttestationValid,
		Cleanup: "verified_absent", Timings: evidence.Timings{ConnectMS: connectMS, CloneMS: cloneMS, BootMS: bootMS, SSHMS: sshMS, CleanupMS: cleanupMS, TotalMS: time.Since(wallStart).Milliseconds()},
		Checks:        evidence.Checks{FirstBootCompleted: true, OperationalAccess: true, BuildCredentialsRejected: allAccountsSealed(accounts)},
		LockPrimitive: vmlock.PrimitiveV3, LockAuthorityIdentity: evidence.LockIdentity{Moref: lockAuthority.Moref, Name: lockAuthority.Name, BIOSUUID: lockAuthority.BIOSUUID, InstanceUUID: lockAuthority.InstanceUUID}, LockOperationID: operationID,
		LockTargetIdentity: evidence.LockIdentity{Moref: lockTarget.Moref, Name: lockTarget.Name, BIOSUUID: lockTarget.BIOSUUID, InstanceUUID: lockTarget.InstanceUUID}, LockAcquiredVersion: lockStatus.AcquiredChangeVersion, AcquisitionProofSHA256: lockStatus.AcquisitionProofSHA256, ValidationLockWAL: filepath.Base(lockWALPath),
	}
	document.SSHHostKeyFingerprint = r.SSH.HostKeyFingerprint()
	document, err = evidence.BindProviderMarker(document)
	if err != nil {
		return evidence.Document{}, fmt.Errorf("bind provider marker: %w", err)
	}
	markerCtx, markerCancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer markerCancel()
	previousMarker, err = r.Provider.ReadMarker(markerCtx, candidateIdentity.Moref, document.ProviderMarker.Key)
	if err != nil {
		return evidence.Document{}, fmt.Errorf("provider marker pre-read failed")
	}
	markerValue = document.ProviderMarker.Value
	markerAttempted = true
	markerPhase = "marker_set"
	if err := r.Provider.WriteMarker(markerCtx, candidateIdentity.Moref, document.ProviderMarker.Key, markerValue); err != nil {
		return evidence.Document{}, fmt.Errorf("provider marker write failed")
	}
	readback, err := r.Provider.ReadMarker(markerCtx, candidateIdentity.Moref, document.ProviderMarker.Key)
	markerPhase = "marker_readback"
	if err != nil || readback != markerValue {
		return evidence.Document{}, fmt.Errorf("provider marker readback failed")
	}
	cloneRecovery := recoveryFor(clone, cloneName)
	cloneRecovery.Lock = recovery.Lock
	recovery = cloneRecovery
	markerPhase = "evidence_publication"
	writeEvidence := r.WriteEvidence
	if writeEvidence == nil {
		writeEvidence = evidence.Write
	}
	if err := writeEvidence(options.EvidenceFile, document); err != nil {
		recoveryRequired = true
		recovery.Marker = markerRecovery(document, candidateIdentity, previousMarker, markerValue, options.Candidate.RunID, markerPhase)
		var uncertain *securefile.CommitUncertainError
		if errors.As(err, &uncertain) {
			recovery.Status = "evidence_committed_durability_uncertain"
			recoveryRequired = true
		}
		return evidence.Document{}, fmt.Errorf("publish evidence: %w", err)
	}
	evidencePublished = true
	markerPhase = "lock_release"
	return document, nil
}

func markerRecovery(document evidence.Document, identity evidence.Identity, previous, owned, runID, phase string) *cleanup.MarkerRecovery {
	return cleanup.NewMarkerRecovery(evidence.MarkerKey, previous, owned, identity.Moref, identity.BIOSUUID, identity.InstanceUUID, identity.ChangeVersion, runID, phase)
}

func restoreProviderMarker(provider vsphere.Provider, candidateMoref, owned, previous string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	current, err := provider.ReadMarker(ctx, candidateMoref, evidence.MarkerKey)
	if err != nil {
		return fmt.Errorf("read marker for recovery: %w", err)
	}
	if current == previous {
		return nil
	}
	if current != owned {
		return fmt.Errorf("marker recovery refused foreign value")
	}
	if err := provider.WriteMarker(ctx, candidateMoref, evidence.MarkerKey, previous); err != nil {
		return fmt.Errorf("restore previous marker: %w", err)
	}
	restored, err := provider.ReadMarker(ctx, candidateMoref, evidence.MarkerKey)
	if err != nil || restored != previous {
		return fmt.Errorf("previous marker restoration was not verified")
	}
	return nil
}

func recoveryFor(clone vsphere.Clone, fallbackName string) cleanup.Recovery {
	name := clone.Name
	if name == "" {
		name = fallbackName
	}
	return cleanup.Recovery{CloneMoref: clone.Identity.Moref, CloneName: name, FolderMoref: clone.FolderMoref, CandidateMoref: clone.CandidateMoref, TaskMoref: clone.TaskMoref, Status: "cleanup_unverified"}
}

func allAccountsSealed(a evidence.AccountChecks) bool {
	return a.BuildLocked && a.BuildExpired && a.BuildNoLogin && a.BuildNoKeys && a.BuildNoSudo && a.AnsibleLocked && a.AnsibleExpired && a.AnsibleNoLogin && a.AnsibleNoKeys && a.AnsibleNoSudo
}
func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
