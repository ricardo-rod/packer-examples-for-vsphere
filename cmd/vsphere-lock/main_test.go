package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vmlock"
	"github.com/vmware/govmomi"
)

func validLockVMPreflightRequest() request {
	started := time.Date(2026, 8, 17, 12, 0, 0, 0, time.UTC)
	return request{Operation: "preflight-lock-vm-cas", Execute: true, LockIdentity: &vmlock.Identity{Moref: "vm-100", Name: "packer-validation-lock-v3", BIOSUUID: "lock-bios", InstanceUUID: "lock-instance"}, Identity: &vmlock.Identity{Moref: "vm-101", Name: "candidate", BIOSUUID: "bios", InstanceUUID: "instance"}, RecoveryPath: "/secure/new-wal.json", RunID: "run", Actor: "probe", StartedAt: started.Format("20060102T150405Z"), Deadline: started.Add(45 * time.Second).Format("20060102T150405Z"), TimeoutSeconds: 45}
}

func TestLockVMPreflightCLIRequiresExecuteAndExactBindings(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*request)
	}{
		{"execute", func(r *request) { r.Execute = false }},
		{"lock identity", func(r *request) { r.LockIdentity = nil }},
		{"identity", func(r *request) { r.Identity = nil }},
		{"incomplete identity", func(r *request) { r.Identity.BIOSUUID = "" }},
		{"same authority and target", func(r *request) { r.Identity.Moref = r.LockIdentity.Moref }},
		{"WAL path", func(r *request) { r.RecoveryPath = "" }},
		{"run ID", func(r *request) { r.RunID = "" }},
		{"actor", func(r *request) { r.Actor = "" }},
		{"hard cap", func(r *request) { r.TimeoutSeconds = 46 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := validLockVMPreflightRequest()
			tt.mutate(&request)
			if _, err := validateOperationRequest(request); err == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
	if status, err := validateOperationRequest(validLockVMPreflightRequest()); err != nil || status != "" {
		t.Fatalf("status=%q err=%v", status, err)
	}
}

func TestLegacyTemplatePreflightsCannotReachProvider(t *testing.T) {
	for _, operation := range []string{"preflight-cas", "preflight-config-cas", "prepare-acquire", "acquire", "release", "verify", "cleanup-stale"} {
		request := validLockVMPreflightRequest()
		request.Operation = operation
		status, err := validateOperationRequest(request)
		if err == nil || status != "unsupported_operation" {
			t.Fatalf("operation=%q status=%q err=%v", operation, status, err)
		}
		t.Run(operation, func(t *testing.T) {
			called := false
			connector := func(context.Context) (*govmomi.Client, error) {
				called = true
				return nil, errors.New("provider contact attempted")
			}
			input := validLockVMPreflightRequest()
			input.Operation = operation
			input.OperationID = "0123456789abcdef0123456789abcdef"
			input.Deadline = time.Now().UTC().Add(45 * time.Second).Format("20060102T150405Z")
			payload, marshalErr := canonicaljson.Marshal(input)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			directory := t.TempDir()
			inputPath, outputPath := filepath.Join(directory, "input.json"), filepath.Join(directory, "output.json")
			if err := os.WriteFile(inputPath, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			stdin, err := os.Open(inputPath)
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			stdout, err := os.OpenFile(outputPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer stdout.Close()
			originalStdin, originalStdout := os.Stdin, os.Stdout
			os.Stdin, os.Stdout = stdin, stdout
			defer func() { os.Stdin, os.Stdout = originalStdin, originalStdout }()
			if code := runWithConnector([]string{"--execute"}, connector); code != 2 {
				t.Fatalf("exit=%d", code)
			}
			if called {
				t.Fatal("legacy operation reached provider connector")
			}
			if _, err := stdout.Seek(0, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			output, err := io.ReadAll(stdout)
			if err != nil || !strings.Contains(string(output), `"status":"unsupported_operation"`) {
				t.Fatalf("output=%q err=%v", output, err)
			}
		})
	}
}

func TestProductionLockVMCLIConfirmationAndDurableBindings(t *testing.T) {
	acquire := validLockVMPreflightRequest()
	acquire.Operation = "acquire-lock-vm"
	if _, err := validateOperationRequest(acquire); err != nil {
		t.Fatal(err)
	}
	acquire.Execute = false
	if status, err := validateOperationRequest(acquire); err == nil || status != "execution_confirmation_required" {
		t.Fatalf("status=%q err=%v", status, err)
	}

	for _, operation := range []string{"verify-lock-vm", "release-lock-vm", "recover-stale-lock-vm"} {
		input := validLockVMPreflightRequest()
		input.Operation = operation
		input.Execute = operation != "verify-lock-vm"
		input.OwnerValueSHA256 = strings.Repeat("a", 64)
		input.AcquisitionProof = strings.Repeat("b", 64)
		if operation == "recover-stale-lock-vm" {
			input.MinimumAgeSeconds = 300
			input.Now = input.StartedAt
		}
		if _, err := validateOperationRequest(input); err != nil {
			t.Fatalf("operation=%s err=%v", operation, err)
		}
		input.AcquisitionProof = ""
		if _, err := validateOperationRequest(input); err == nil {
			t.Fatalf("operation=%s accepted missing proof", operation)
		}
	}

	status := validLockVMPreflightRequest()
	status.Operation, status.Execute, status.RunID, status.Actor = "status-lock-vm", false, "", ""
	if _, err := validateOperationRequest(status); err != nil {
		t.Fatal(err)
	}
}
