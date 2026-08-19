package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vsphere"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
)

const maxRequestBytes = 256 * 1024

type request struct {
	Operation         string           `json:"operation"`
	CandidateMoref    string           `json:"candidate_moref,omitempty"`
	RunID             string           `json:"run_id,omitempty"`
	Actor             string           `json:"actor,omitempty"`
	StartedAt         string           `json:"started_at,omitempty"`
	Lease             *vmlock.Lease    `json:"lease,omitempty"`
	Identity          *vmlock.Identity `json:"candidate_identity,omitempty"`
	LockIdentity      *vmlock.Identity `json:"lock_identity,omitempty"`
	MinimumAgeSeconds int              `json:"minimum_age_seconds,omitempty"`
	Now               string           `json:"now,omitempty"`
	TimeoutSeconds    int              `json:"timeout_seconds"`
	OperationID       string           `json:"operation_id"`
	Deadline          string           `json:"deadline"`
	Execute           bool             `json:"execute,omitempty"`
	RecoveryPath      string           `json:"recovery_path,omitempty"`
	OwnerValueSHA256  string           `json:"owner_value_sha256,omitempty"`
	AcquisitionProof  string           `json:"acquisition_proof_sha256,omitempty"`
}

type response struct {
	OK          bool                            `json:"ok"`
	Status      string                          `json:"status"`
	Error       string                          `json:"error,omitempty"`
	LockVMV3    *vmlock.LockVMPreflightResultV3 `json:"lock_vm_preflight_v3,omitempty"`
	LockStatus  *vmlock.LockVMStatusV3          `json:"lock_vm_status_v3,omitempty"`
	Outcome     string                          `json:"outcome,omitempty"`
	OperationID string                          `json:"operation_id,omitempty"`
}

func main() { os.Exit(run(os.Args[1:])) }

func run(arguments []string) int {
	return runWithConnector(arguments, connect)
}

type connectFunc func(context.Context) (*govmomi.Client, error)

func runWithConnector(arguments []string, connector connectFunc) int {
	execute := false
	if len(arguments) == 1 && arguments[0] == "--execute" {
		execute = true
	} else if len(arguments) != 0 {
		emit(response{Status: "invalid_request", Error: "command line is invalid"})
		return 2
	}
	payload, err := io.ReadAll(io.LimitReader(os.Stdin, maxRequestBytes+1))
	if err != nil || len(payload) > maxRequestBytes {
		emit(response{Status: "invalid_request", Error: "lock request is unreadable"})
		return 2
	}
	var input request
	decodeErr := canonicaljson.DecodeStrict(payload, maxRequestBytes, &input)
	input.Execute = execute
	deadline, deadlineErr := time.Parse("20060102T150405Z", input.Deadline)
	if decodeErr != nil || input.TimeoutSeconds < 1 || input.TimeoutSeconds > 300 || deadlineErr != nil || time.Now().UTC().After(deadline) || !validOperationID(input.OperationID) {
		emit(response{Status: "invalid_request", Error: "lock request is invalid"})
		return 2
	}
	if status, validationErr := validateOperationRequest(input); validationErr != nil {
		emit(response{Status: status, Error: validationErr.Error()})
		return 2
	}
	if input.Operation == "legacy-status" {
		state := ""
		if wal, walErr := vmlock.LoadWAL(input.RecoveryPath); walErr == nil {
			state = wal.State
		} else if wal, walErr := vmlock.LoadConfigWALV2(input.RecoveryPath); walErr == nil {
			state = wal.State
		} else {
			emit(response{Status: "legacy_status_failed", Error: "legacy lock WAL status failed", OperationID: input.OperationID})
			return 1
		}
		emit(response{OK: true, Status: "legacy_audit", Outcome: state, OperationID: input.OperationID})
		return 0
	}
	childDeadline := time.Now().Add(time.Duration(input.TimeoutSeconds) * time.Second)
	if deadline.Before(childDeadline) {
		childDeadline = deadline
	}
	ctx, cancel := context.WithDeadline(context.Background(), childDeadline)
	defer cancel()
	client, err := connector(ctx)
	if err != nil {
		emit(response{Status: "connection_failed", Error: "vSphere lock connection failed"})
		return 1
	}
	defer func() {
		logoutCtx, logoutCancel := context.WithDeadline(context.Background(), childDeadline)
		defer logoutCancel()
		_ = client.Logout(logoutCtx)
	}()
	backend := vsphere.NewAnnotationBackend(client.Client)
	switch input.Operation {
	case "acquire-lock-vm":
		started, _ := time.Parse("20060102T150405Z", input.StartedAt)
		status, acquireErr := vmlock.AcquireLockVMV3(ctx, backend, *input.LockIdentity, *input.Identity, input.OperationID, input.RunID, input.Actor, started, input.Deadline, vmlock.FileLockVMWALV3{Path: input.RecoveryPath})
		if acquireErr != nil {
			emit(response{Status: "lock_vm_acquire_recovery_required", Error: "lock VM acquisition failed", OperationID: input.OperationID, LockStatus: &status})
			return 1
		}
		emit(response{OK: true, Status: "lock_vm_acquired", OperationID: input.OperationID, LockStatus: &status})
		return 0
	case "verify-lock-vm":
		binding := lockBinding(input)
		status, verifyErr := vmlock.VerifyOwnedLockVMV3(ctx, backend, vmlock.FileLockVMWALV3{Path: input.RecoveryPath}, binding)
		if verifyErr != nil {
			emit(response{Status: "lock_vm_ownership_lost", Error: "lock VM ownership verification failed", OperationID: input.OperationID, LockStatus: &status})
			return 1
		}
		emit(response{OK: true, Status: "lock_vm_owned", OperationID: input.OperationID, LockStatus: &status})
		return 0
	case "release-lock-vm":
		status, releaseErr := vmlock.ReleaseOwnedLockVMV3(ctx, backend, vmlock.FileLockVMWALV3{Path: input.RecoveryPath}, lockBinding(input), deadline)
		if releaseErr != nil {
			emit(response{Status: "lock_vm_release_recovery_required", Error: "lock VM release failed", OperationID: input.OperationID, LockStatus: &status})
			return 1
		}
		emit(response{OK: true, Status: "lock_vm_released", OperationID: input.OperationID, LockStatus: &status})
		return 0
	case "status-lock-vm":
		status, statusErr := vmlock.StatusLockVMV3(ctx, backend, vmlock.FileLockVMWALV3{Path: input.RecoveryPath}, *input.LockIdentity, *input.Identity, input.OperationID)
		if statusErr != nil {
			emit(response{Status: "lock_vm_status_failed", Error: "lock VM status failed", OperationID: input.OperationID})
			return 1
		}
		emit(response{OK: true, Status: "lock_vm_status", OperationID: input.OperationID, LockStatus: &status})
		return 0
	case "recover-stale-lock-vm":
		now, _ := time.Parse("20060102T150405Z", input.Now)
		status, recoveryErr := vmlock.RecoverStaleLockVMV3(ctx, backend, vmlock.FileLockVMWALV3{Path: input.RecoveryPath}, lockBinding(input), time.Duration(input.MinimumAgeSeconds)*time.Second, now, deadline)
		if recoveryErr != nil {
			emit(response{Status: "lock_vm_recovery_failed", Error: "lock VM stale recovery failed", OperationID: input.OperationID, LockStatus: &status})
			return 1
		}
		emit(response{OK: true, Status: "lock_vm_recovered", OperationID: input.OperationID, LockStatus: &status})
		return 0
	case "preflight-cas":
		emit(response{Status: "unsupported_operation", Error: "legacy annotation-only preflight is unsupported for new execution"})
		return 2
	case "preflight-config-cas":
		emit(response{Status: "unsupported_operation", Error: "template configuration preflight is unsupported for new execution"})
		return 2
	case "preflight-lock-vm-cas":
		started, _ := time.Parse("20060102T150405Z", input.StartedAt)
		store := vmlock.FileLockVMWALV3{Path: input.RecoveryPath}
		result, preflightErr := vmlock.RunLockVMPreflightV3(ctx, backend, *input.LockIdentity, *input.Identity, input.OperationID, input.RunID, input.Actor, started, input.Deadline, store)
		if preflightErr != nil {
			emit(response{Status: "lock_vm_preflight_recovery_required", Error: "lock VM CAS preflight failed", OperationID: input.OperationID, LockVMV3: &result})
			return 1
		}
		emit(response{OK: true, Status: "lock_vm_preflight_passed", LockVMV3: &result, OperationID: input.OperationID})
		return 0
	default:
		emit(response{Status: "invalid_request", Error: "lock operation is invalid"})
		return 2
	}
}

func validateOperationRequest(input request) (string, error) {
	if input.Operation == "preflight-cas" || input.Operation == "preflight-config-cas" || input.Operation == "prepare-acquire" || input.Operation == "acquire" || input.Operation == "release" || input.Operation == "verify" || input.Operation == "cleanup-stale" {
		return "unsupported_operation", fmt.Errorf("legacy template preflight is unsupported for new execution")
	}
	if input.Operation == "legacy-status" {
		if input.Execute || input.RecoveryPath == "" {
			return "invalid_request", fmt.Errorf("legacy status requires one WAL path and no mutation confirmation")
		}
		return "", nil
	}
	allowed := map[string]bool{"preflight-lock-vm-cas": true, "acquire-lock-vm": true, "verify-lock-vm": true, "release-lock-vm": true, "status-lock-vm": true, "recover-stale-lock-vm": true}
	if !allowed[input.Operation] {
		return "invalid_request", fmt.Errorf("lock operation is invalid")
	}
	mutation := input.Operation == "preflight-lock-vm-cas" || input.Operation == "acquire-lock-vm" || input.Operation == "release-lock-vm" || input.Operation == "recover-stale-lock-vm"
	if mutation != input.Execute {
		return "execution_confirmation_required", fmt.Errorf("lock VM mutation confirmation is invalid")
	}
	if input.LockIdentity == nil || input.Identity == nil || !validCLIIdentity(*input.LockIdentity) || !validCLIIdentity(*input.Identity) || input.LockIdentity.Moref == input.Identity.Moref || input.RecoveryPath == "" || input.RunID == "" || input.Actor == "" {
		if input.Operation == "preflight-lock-vm-cas" || input.Operation == "acquire-lock-vm" {
			return "invalid_request", fmt.Errorf("lock VM acquisition requires exact identities, new WAL path, run ID, actor, and timing bounds")
		}
		if input.LockIdentity == nil || input.Identity == nil || input.RecoveryPath == "" {
			return "invalid_request", fmt.Errorf("lock VM operation requires exact identities and WAL path")
		}
	}
	started, err := time.Parse("20060102T150405Z", input.StartedAt)
	deadline, deadlineErr := time.Parse("20060102T150405Z", input.Deadline)
	if (input.Operation == "preflight-lock-vm-cas" || input.Operation == "acquire-lock-vm") && (err != nil || deadlineErr != nil || !deadline.After(started) || deadline.Sub(started) > 45*time.Second || input.TimeoutSeconds > 45) {
		return "invalid_request", fmt.Errorf("preflight-lock-vm-cas timing bounds are invalid")
	}
	if input.Operation == "verify-lock-vm" || input.Operation == "release-lock-vm" || input.Operation == "recover-stale-lock-vm" {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(input.OwnerValueSHA256) || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(input.AcquisitionProof) {
			return "invalid_request", fmt.Errorf("exact durable lock proof is required")
		}
	}
	if input.Operation == "recover-stale-lock-vm" {
		if _, err := time.Parse("20060102T150405Z", input.Now); err != nil || input.MinimumAgeSeconds < 300 || input.MinimumAgeSeconds > 7*24*3600 {
			return "invalid_request", fmt.Errorf("stale recovery bounds are invalid")
		}
	}
	return "", nil
}

func lockBinding(input request) vmlock.LockVMBindingV3 {
	return vmlock.LockVMBindingV3{Authority: *input.LockIdentity, Target: *input.Identity, OperationID: input.OperationID, OwnerValueSHA256: input.OwnerValueSHA256, AcquisitionProofSHA256: input.AcquisitionProof}
}

func validCLIIdentity(identity vmlock.Identity) bool {
	return regexp.MustCompile(`^vm-[0-9]+$`).MatchString(identity.Moref) && identity.Name != "" && identity.BIOSUUID != "" && identity.InstanceUUID != "" && !strings.ContainsAny(identity.Name+identity.BIOSUUID+identity.InstanceUUID, "\r\n\x00")
}

func validOperationID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, r := range value {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func connect(ctx context.Context) (*govmomi.Client, error) {
	rawURL, username, password := os.Getenv("GOVC_URL"), os.Getenv("GOVC_USERNAME"), os.Getenv("GOVC_PASSWORD")
	if rawURL == "" || username == "" || password == "" {
		return nil, fmt.Errorf("required connection environment is missing")
	}
	endpoint, err := url.Parse(rawURL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, fmt.Errorf("connection URL is invalid")
	}
	insecure, err := booleanEnvironment("GOVC_INSECURE")
	if err != nil {
		return nil, err
	}
	credentials := url.UserPassword(username, password)
	soapClient := soap.NewClient(endpoint, insecure)
	if roots := os.Getenv("GOVC_TLS_CA_CERTS"); roots != "" {
		if err := soapClient.SetRootCAs(roots); err != nil {
			return nil, err
		}
	}
	password, username = "", ""
	_ = os.Unsetenv("GOVC_PASSWORD")
	_ = os.Unsetenv("GOVC_USERNAME")
	vimClient, err := vim25.NewClient(ctx, soapClient)
	if err != nil {
		return nil, err
	}
	client := &govmomi.Client{Client: vimClient, SessionManager: session.NewManager(vimClient)}
	return client, client.Login(ctx, credentials)
}

func booleanEnvironment(name string) (bool, error) {
	switch strings.ToLower(os.Getenv(name)) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, fmt.Errorf("boolean environment is invalid")
	}
}

func emit(value response) {
	payload, _ := canonicaljson.Marshal(value)
	_, _ = os.Stdout.Write(payload)
}
