package validation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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

type fakeProvider struct {
	fail            string
	calls           []string
	absent          bool
	marker          string
	clones          int
	candidateCalls  int
	mutateCandidate bool
	annotation      string
	changeVersion   string
	markerReads     int
	markerWrites    int
	lockVersion     string
	lockExtraConfig []vmlock.ExtraConfigEntryV3
	availableNames  []string
	cloneNames      []string
	cleanupMorefs   []string
}

func (f *fakeProvider) call(name string) error {
	f.calls = append(f.calls, name)
	if f.fail == name {
		return errors.New("injected failure")
	}
	return nil
}
func (f *fakeProvider) ResolveCandidate(_ context.Context, name string) (evidence.Identity, error) {
	f.candidateCalls++
	if err := f.call("candidate"); err != nil {
		return evidence.Identity{}, err
	}
	if f.changeVersion == "" {
		f.changeVersion = "1"
	}
	changeVersion := f.changeVersion
	if f.mutateCandidate && f.candidateCalls > 1 {
		changeVersion += "m"
	}
	return evidence.Identity{Moref: "vm-101", BIOSUUID: "42000000-0000-0000-0000-000000000001", InstanceUUID: "50000000-0000-0000-0000-000000000001", Name: name, ChangeVersion: changeVersion}, nil
}
func (f *fakeProvider) ResolveLockAuthority(context.Context, string) (vmlock.Identity, error) {
	if err := f.call("lock-authority"); err != nil {
		return vmlock.Identity{}, err
	}
	return vmlock.Identity{Moref: "vm-100", Name: "packer-validation-lock-v3", BIOSUUID: "42000000-0000-0000-0000-000000000100", InstanceUUID: "50000000-0000-0000-0000-000000000100"}, nil
}
func (f *fakeProvider) EnsureNameAvailable(_ context.Context, name string) error {
	f.availableNames = append(f.availableNames, name)
	return f.call("available")
}
func (f *fakeProvider) ResolveTargets(context.Context, string) (evidence.Targets, error) {
	if err := f.call("targets"); err != nil {
		return evidence.Targets{}, err
	}
	return evidence.Targets{Datacenter: "datacenter-1", Folder: "group-v2", Datastore: "datastore-3", ResourcePool: "resgroup-4", Network: "network-5"}, nil
}
func (f *fakeProvider) ClonePoweredOff(_ context.Context, _ string, cloneName string, _ string) (vsphere.Clone, error) {
	f.clones++
	f.cloneNames = append(f.cloneNames, cloneName)
	if f.fail == "clone-after-create" {
		return vsphere.Clone{Identity: evidence.Identity{Moref: "vm-102"}, TaskMoref: "task-77", CandidateMoref: "vm-101", FolderMoref: "group-v2", Name: cloneName}, errors.New("cancelled after create")
	}
	if f.fail == "clone-unknown" {
		return vsphere.Clone{TaskMoref: "task-88", CandidateMoref: "vm-101", FolderMoref: "group-v2", Name: cloneName, OutcomeUnknown: true}, errors.New("provider unavailable")
	}
	if f.fail == "control-clone-after-create" && f.clones > 1 {
		return vsphere.Clone{Identity: evidence.Identity{Moref: "vm-103"}, TaskMoref: "task-99", CandidateMoref: "vm-101", FolderMoref: "group-v2", Name: cloneName}, errors.New("cancelled after control create")
	}
	if f.fail == "control-clone-no-reference" && f.clones > 1 {
		return vsphere.Clone{TaskMoref: "task-100", CandidateMoref: "vm-101", FolderMoref: "group-v2", Name: cloneName}, errors.New("invalid clone task result")
	}
	if err := f.call("clone"); err != nil {
		return vsphere.Clone{}, err
	}
	moref := "vm-102"
	bios := "42000000-0000-0000-0000-000000000002"
	instance := "50000000-0000-0000-0000-000000000002"
	if f.clones > 1 {
		moref = "vm-103"
		bios = "42000000-0000-0000-0000-000000000003"
		instance = "50000000-0000-0000-0000-000000000003"
	}
	return vsphere.Clone{Identity: evidence.Identity{Moref: moref, BIOSUUID: bios, InstanceUUID: instance, Name: cloneName, ChangeVersion: "1"}, MAC: "00:50:56:aa:bb:cc"}, nil
}
func (f *fakeProvider) Configure(context.Context, string, string, []guestinfo.Entry, string) error {
	return f.call("configure")
}
func (f *fakeProvider) PowerOn(context.Context, string) error { return f.call("poweron") }
func (f *fakeProvider) WaitIPv4(context.Context, string, string) (string, error) {
	if err := f.call("wait"); err != nil {
		return "", err
	}
	return "192.0.2.10", nil
}
func (f *fakeProvider) PowerOff(_ context.Context, moref string) error {
	f.cleanupMorefs = append(f.cleanupMorefs, "poweroff:"+moref)
	return f.call("poweroff")
}
func (f *fakeProvider) Destroy(_ context.Context, moref string) error {
	f.cleanupMorefs = append(f.cleanupMorefs, "destroy:"+moref)
	return f.call("destroy")
}
func (f *fakeProvider) Absent(_ context.Context, moref string) (bool, error) {
	f.cleanupMorefs = append(f.cleanupMorefs, "absent:"+moref)
	if err := f.call("absent"); err != nil {
		return false, err
	}
	return f.absent, nil
}
func (f *fakeProvider) Close(context.Context) error { return nil }
func (f *fakeProvider) WriteMarker(_ context.Context, _ string, _ string, value string) error {
	f.markerWrites++
	if err := f.call("marker-write"); err != nil {
		return err
	}
	f.marker = value
	if f.fail == "marker-write-after-set" && f.markerWrites == 1 {
		return errors.New("write result lost")
	}
	if f.fail == "marker-restore" && f.markerWrites > 1 {
		return errors.New("restore failed")
	}
	return nil
}
func (f *fakeProvider) ReadMarker(context.Context, string, string) (string, error) {
	f.markerReads++
	if err := f.call("marker-read"); err != nil {
		return "", err
	}
	if f.fail == "marker-readback" && f.markerReads == 2 {
		return "", errors.New("readback failed")
	}
	if f.fail == "marker-mismatch" && f.markerReads >= 2 {
		f.marker = "foreign"
		return "foreign", nil
	}
	return f.marker, nil
}
func (f *fakeProvider) ReadLockState(_ context.Context, moref string) (vmlock.State, error) {
	if f.changeVersion == "" {
		f.changeVersion = "1"
	}
	return vmlock.State{Moref: moref, Name: "linux-rhel-10.2-candidate-20260809T120000Z-run-1", BIOSUUID: "42000000-0000-0000-0000-000000000001", InstanceUUID: "50000000-0000-0000-0000-000000000001", Annotation: f.annotation, ChangeVersion: f.changeVersion}, nil
}
func (f *fakeProvider) CASAnnotation(_ context.Context, _ string, changeVersion, annotation string) error {
	step := "lock-release"
	if strings.Contains(annotation, vmlock.Delimiter) {
		step = "lock-acquire"
	}
	if err := f.call(step); err != nil {
		return err
	}
	if changeVersion != f.changeVersion {
		return vmlock.ErrContended
	}
	f.annotation = annotation
	f.changeVersion += "x"
	return nil
}
func (f *fakeProvider) ReadLockAuthorityV3(context.Context, string) (vmlock.LockVMStateV3, error) {
	if f.lockVersion == "" {
		f.lockVersion = "10"
	}
	identity, err := f.ResolveLockAuthority(context.Background(), "")
	if err != nil {
		return vmlock.LockVMStateV3{}, err
	}
	return vmlock.LockVMStateV3{Authority: identity, ChangeVersion: f.lockVersion, ExtraConfig: append([]vmlock.ExtraConfigEntryV3(nil), f.lockExtraConfig...)}, nil
}
func (f *fakeProvider) ReadTargetCandidateV3(context.Context, string) (vmlock.Identity, error) {
	return vmlock.Identity{Moref: "vm-101", Name: "linux-rhel-10.2-candidate-20260809T120000Z-run-1", BIOSUUID: "42000000-0000-0000-0000-000000000001", InstanceUUID: "50000000-0000-0000-0000-000000000001"}, nil
}
func (f *fakeProvider) CASLockExtraConfigV3(_ context.Context, _ string, changeVersion, value string) error {
	step := "lock-acquire"
	if value == "" {
		step = "lock-release"
	}
	if err := f.call(step); err != nil {
		return err
	}
	if f.lockVersion == "" {
		f.lockVersion = "10"
	}
	if changeVersion != f.lockVersion {
		return vmlock.ErrLockVMContendedV3
	}
	if value == "" {
		f.lockExtraConfig = nil
	} else {
		f.lockExtraConfig = []vmlock.ExtraConfigEntryV3{{Key: vmlock.ReservedKeyV3, Value: value}}
	}
	f.lockVersion += "x"
	return nil
}

type fakeSSH struct {
	fail                           bool
	fingerprint                    string
	expectedInstance, expectedHost string
	keyFingerprint                 string
	runs                           int
	sameMachine                    bool
}

func (f *fakeSSH) SetSigner(signer ssh.Signer) {
	f.keyFingerprint = ssh.FingerprintSHA256(signer.PublicKey())
}
func (f *fakeSSH) HostKeyFingerprint() string { return f.fingerprint }
func (f *fakeSSH) ResetHostKey()              {}
func (f *fakeSSH) Run(context.Context, string, []byte) (guestcheck.Result, error) {
	f.runs++
	if f.fail {
		return guestcheck.Result{}, errors.New("ssh failed")
	}
	account := guestcheck.Account{Locked: true, Expired: true, NoLogin: true, NoKeys: true, NoSudo: true}
	instance, host, machine := f.expectedInstance, f.expectedHost, strings.Repeat("a", 64)
	if f.runs > 1 {
		instance = "validation-20260809T120000Z-a1b2c3d4c"
		host = "rhel102-val-20260809t130000z-a1b2c3d4c"
		machine = strings.Repeat("c", 64)
		if f.sameMachine {
			machine = strings.Repeat("a", 64)
		}
	}
	return guestcheck.Result{CloudInitStatus: "done", CloudID: "vmware", CloudInitVersion: "24.4", DataSourceVMware: true, InstanceID: instance, Hostname: host, GuestIPv4: "192.0.2.10", SelectedMAC: "00:50:56:aa:bb:cc", VMToolsActive: true, ValidationPasswordLock: true, ValidationSudo: true, AuthorizedKeyFingerprint: f.keyFingerprint, Build: account, Ansible: account, MachineIDValid: true, MachineIDHash: machine, DBusMachineIDSymlink: true, SealAttestationValid: true, SealAttestationHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}, nil
}

func testOptions(t *testing.T) (Options, string) {
	t.Helper()
	candidate, _ := naming.Parse("linux-rhel-10.2-candidate-20260809T120000Z-run-1")
	path := filepath.Join(t.TempDir(), "evidence.json")
	now := time.Date(2026, 8, 9, 13, 0, 0, 0, time.UTC)
	return Options{Candidate: candidate, Profile: config.Profile{BuildUsername: "packer", AnsibleUsername: "ansible", ValidationLockVM: "/DC/vm/Infrastructure/packer-validation-lock-v3"}, Network: "network", EvidenceFile: path, Nonce: "a1b2c3d4", Now: func() time.Time { return now }}, path
}

func TestRunWALCreateFailureMakesNoCASCalls(t *testing.T) {
	options, _ := testOptions(t)
	provider := &fakeProvider{absent: true}
	sshClient := &fakeSSH{}
	if err := os.WriteFile(options.EvidenceFile+".lock-wal-v3.json", []byte("unsafe"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := Runner{Provider: provider, SSH: sshClient}
	if _, err := runner.Run(context.Background(), options); err == nil || !strings.Contains(err.Error(), "WAL intent") {
		t.Fatalf("err=%v", err)
	}
	if slices.Contains(provider.calls, "lock-acquire") {
		t.Fatalf("provider calls=%v", provider.calls)
	}
}

func TestRunPublishesOnlyAfterVerifiedCleanup(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{absent: true}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	document, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if document.Cleanup != "verified_absent" {
		t.Fatalf("cleanup = %q", document.Cleanup)
	}
	if len(provider.availableNames) != 2 || len(provider.cloneNames) != 2 || provider.availableNames[0] != document.ValidationClone || provider.availableNames[1] != document.ControlCloneIdentity.Name || provider.cloneNames[0] != document.ValidationClone || provider.cloneNames[1] != document.ControlCloneIdentity.Name || document.ControlCloneIdentity.Name != document.ValidationClone+"c" {
		t.Fatalf("available=%v clones=%v validation=%q control=%q", provider.availableNames, provider.cloneNames, document.ValidationClone, document.ControlCloneIdentity.Name)
	}
	wantCleanup := []string{"poweroff:vm-102", "destroy:vm-102", "absent:vm-102", "poweroff:vm-103", "destroy:vm-103", "absent:vm-103"}
	if !slices.Equal(provider.cleanupMorefs, wantCleanup) {
		t.Fatalf("cleanup references = %v", provider.cleanupMorefs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	positions := map[string]int{}
	for index, call := range provider.calls {
		positions[call] = index
	}
	if positions["absent"] >= positions["marker-write"] || positions["marker-write"] >= positions["marker-read"] {
		t.Fatalf("provider calls = %v", provider.calls)
	}
}

func TestRunFailureCleansAndSuppressesEvidence(t *testing.T) {
	for _, step := range []string{"configure", "poweron", "wait"} {
		t.Run(step, func(t *testing.T) {
			options, path := testOptions(t)
			provider := &fakeProvider{fail: step, absent: true}
			sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
			if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
				t.Fatal("Run() succeeded")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("evidence exists after %s failure", step)
			}
			seen := map[string]bool{}
			for _, call := range provider.calls {
				seen[call] = true
			}
			if !seen["absent"] || !seen["lock-release"] {
				t.Fatalf("cleanup not verified: %v", provider.calls)
			}
		})
	}
}

func assertMarkerRecovery(t *testing.T, path, previous string) {
	t.Helper()
	payload, err := os.ReadFile(path + ".cleanup-recovery.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) > 16*1024 {
		t.Fatal("recovery exceeds bound")
	}
	var recovery cleanup.Recovery
	if err := json.Unmarshal(payload, &recovery); err != nil || recovery.Marker == nil {
		t.Fatalf("recovery=%s err=%v", payload, err)
	}
	previousHash := sha256.Sum256([]byte(previous))
	ownedHash := sha256.Sum256([]byte(recovery.Marker.OwnedValue))
	if recovery.Marker.PreviousValue != previous || recovery.Marker.PreviousSHA256 != hex.EncodeToString(previousHash[:]) || recovery.Marker.OwnedValue == "" || recovery.Marker.OwnedSHA256 != hex.EncodeToString(ownedHash[:]) || recovery.Marker.EvidenceFieldKey != evidence.MarkerKey || recovery.Marker.CandidateMoref != "vm-101" || recovery.Marker.CandidateBIOSUUID == "" || recovery.Marker.CandidateInstanceUUID == "" || recovery.Marker.CandidateChangeVersion == "" || recovery.Marker.RunID != "run-1" || recovery.Marker.FailurePhase == "" {
		t.Fatalf("marker recovery=%+v", recovery.Marker)
	}
	info, _ := os.Stat(path + ".cleanup-recovery.json")
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%o", info.Mode().Perm())
	}
}

func TestRunPrecloneFailureDoesNotMutate(t *testing.T) {
	for _, step := range []string{"available", "candidate", "targets", "clone"} {
		t.Run(step, func(t *testing.T) {
			options, path := testOptions(t)
			provider := &fakeProvider{fail: step, absent: true}
			sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
			if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
				t.Fatal("Run() succeeded")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("evidence exists")
			}
			for _, call := range provider.calls {
				if call == "poweroff" || call == "destroy" {
					t.Fatalf("preclone failure mutated provider: %v", provider.calls)
				}
			}
		})
	}
}

func TestCleanupAttemptsDestroyAndVerificationAfterPowerOffFailure(t *testing.T) {
	options, _ := testOptions(t)
	provider := &fakeProvider{fail: "poweroff", absent: true}
	sshClient := &fakeSSH{fail: true, fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
	_, _ = (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options)
	seen := map[string]bool{}
	for _, call := range provider.calls {
		seen[call] = true
	}
	if !seen["poweroff"] || !seen["destroy"] || !seen["absent"] {
		t.Fatalf("cleanup calls = %v", provider.calls)
	}
}

func TestCloneCreatedBeforeCancellationIsCleanedByExactMoref(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{fail: "clone-after-create", absent: true}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
		t.Fatal("Run() succeeded")
	}
	seen := map[string]bool{}
	for _, call := range provider.calls {
		seen[call] = true
	}
	if !seen["poweroff"] || !seen["destroy"] || !seen["absent"] {
		t.Fatalf("calls=%v", provider.calls)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("evidence exists")
	}
}

func TestUnknownCloneTaskWritesTaskRecovery(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{fail: "clone-unknown"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil || !strings.Contains(err.Error(), "cleanup_unverified") {
		t.Fatalf("error=%v", err)
	}
	payload, err := os.ReadFile(path + ".cleanup-recovery.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(payload, []byte(`"task_moref":"task-88"`)) || !bytes.Contains(payload, []byte(`"candidate_moref":"vm-101"`)) {
		t.Fatalf("recovery=%s", payload)
	}
	expectedName, _, _ := naming.Clone(options.Candidate, options.Now(), options.Nonce)
	if !bytes.Contains(payload, []byte(`"clone_name":"`+expectedName+`"`)) {
		t.Fatalf("recovery does not contain exact compact clone name: %s", payload)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("evidence exists")
	}
}

func TestRunCleanupFailureWritesRecoveryNotEvidence(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{fail: "destroy", absent: false}
	sshClient := &fakeSSH{fail: true, fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
		t.Fatal("Run() succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("promotable evidence exists")
	}
	recovery := path + ".cleanup-recovery.json"
	info, err := os.Stat(recovery)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("recovery mode = %o", info.Mode().Perm())
	}
}

func TestMarkerWriteOrReadFailureSuppressesEvidence(t *testing.T) {
	for _, step := range []string{"marker-write", "marker-read"} {
		t.Run(step, func(t *testing.T) {
			options, path := testOptions(t)
			provider := &fakeProvider{fail: step, absent: true}
			sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
			if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
				t.Fatal("Run() succeeded")
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("evidence exists")
			}
		})
	}
}

func TestMarkerPostWriteFailuresRestorePreviousValue(t *testing.T) {
	for _, failure := range []string{"marker-write-after-set", "marker-readback"} {
		t.Run(failure, func(t *testing.T) {
			options, path := testOptions(t)
			provider := &fakeProvider{fail: failure, absent: true, marker: "previous"}
			sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
			if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
				t.Fatal("marker failure accepted")
			}
			if provider.marker != "previous" {
				t.Fatalf("marker = %q", provider.marker)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatal("evidence exists")
			}
			assertMarkerRecovery(t, path, "previous")
		})
	}
}

func TestForeignMarkerIsNotClobberedAndWritesRecovery(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{fail: "marker-mismatch", absent: true, marker: "previous"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil || !strings.Contains(err.Error(), "marker_recovery_required") {
		t.Fatalf("error = %v", err)
	}
	if provider.marker == "previous" {
		t.Fatal("foreign marker was overwritten")
	}
	if _, err := os.Stat(path + ".cleanup-recovery.json"); err != nil {
		t.Fatal(err)
	}
	assertMarkerRecovery(t, path, "previous")
}

func TestEvidencePublicationFailureRestoresMarker(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{absent: true, marker: "previous"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	runner := Runner{Provider: provider, SSH: sshClient, WriteEvidence: func(path string, document evidence.Document) error {
		if err := evidence.Write(path, document); err != nil {
			return err
		}
		return &securefile.CommitUncertainError{Err: errors.New("directory fsync failed after commit")}
	}}
	if _, err := runner.Run(context.Background(), options); err == nil {
		t.Fatal("publication failure accepted")
	}
	if provider.marker != "previous" {
		t.Fatalf("marker = %q", provider.marker)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("committed evidence was incorrectly claimed absent")
	}
	if _, err := os.Stat(path + ".cleanup-recovery.json"); err != nil {
		t.Fatal("committed-but-uncertain evidence recovery is missing")
	}
	assertMarkerRecovery(t, path, "previous")
}

func TestMarkerRestoreFailureWritesRecovery(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{fail: "marker-restore", absent: true, marker: "previous"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	runner := Runner{Provider: provider, SSH: sshClient, WriteEvidence: func(string, evidence.Document) error { return errors.New("publish failed") }}
	if _, err := runner.Run(context.Background(), options); err == nil || !strings.Contains(err.Error(), "marker_recovery_required") {
		t.Fatalf("error = %v", err)
	}
	if _, err := os.Stat(path + ".cleanup-recovery.json"); err != nil {
		t.Fatal(err)
	}
	assertMarkerRecovery(t, path, "previous")
}

func TestLockReleaseFailureKeepsEvidenceMarkerAndRequiresResolvedWALRecovery(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{fail: "lock-release", absent: true, marker: "previous"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil || !strings.Contains(err.Error(), "lock_recovery_required") {
		t.Fatalf("error = %v", err)
	}
	if provider.marker == "previous" {
		t.Fatalf("marker = %q", provider.marker)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("published evidence was incorrectly removed: %v", err)
	}
	if _, err := os.Stat(path + ".cleanup-recovery.json"); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path + ".cleanup-recovery.json")
	if err != nil || !bytes.Contains(payload, []byte(`"lock_recovery"`)) || bytes.Contains(payload, []byte(`"marker_recovery"`)) {
		t.Fatalf("recovery=%s err=%v", payload, err)
	}
}

func TestMachineIDMustDifferAcrossTwoCleanClones(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{absent: true}
	sshClient := &fakeSSH{sameMachine: true, fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
		t.Fatal("equal machine IDs accepted")
	}
	if provider.clones != 2 {
		t.Fatalf("clones=%d", provider.clones)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("evidence exists")
	}
}

func TestCandidateMutationSuppressesMarkerAndEvidence(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{absent: true, mutateCandidate: true}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
		t.Fatal("candidate mutation accepted")
	}
	if provider.marker != "" || strings.Contains(strings.Join(provider.calls, ","), "marker-write") {
		t.Fatal("marker published for changed candidate")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("evidence exists")
	}
}

func TestControlClonePartialFailureIsCleaned(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{absent: true, fail: "control-clone-after-create"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil {
		t.Fatal("partial control clone failure accepted")
	}
	if !strings.Contains(strings.Join(provider.calls, ","), "destroy,absent") {
		t.Fatalf("control clone was not cleaned: %v", provider.calls)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("evidence exists")
	}
}

func TestControlCloneWithoutExactReferenceWritesRecovery(t *testing.T) {
	options, path := testOptions(t)
	provider := &fakeProvider{absent: true, fail: "control-clone-no-reference"}
	sshClient := &fakeSSH{fingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC", expectedInstance: "validation-20260809T120000Z-a1b2c3d4", expectedHost: "rhel102-val-20260809t130000z-a1b2c3d4"}
	if _, err := (Runner{Provider: provider, SSH: sshClient}).Run(context.Background(), options); err == nil || !strings.Contains(err.Error(), "cleanup_unverified") {
		t.Fatalf("missing cleanup failure: %v", err)
	}
	recovery, err := os.ReadFile(path + ".cleanup-recovery.json")
	if err != nil || !bytes.Contains(recovery, []byte(`"task_moref":"task-100"`)) {
		t.Fatalf("missing task recovery record: %v %s", err, recovery)
	}
}
