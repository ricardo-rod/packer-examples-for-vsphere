package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(t *testing.T, arguments ...string) (int, string) {
	t.Helper()
	original := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = writer
	status := run(arguments)
	writer.Close()
	os.Stdout = original
	payload, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return status, string(payload)
}

func planArguments(t *testing.T) []string {
	t.Helper()
	directory := t.TempDir()
	profile := filepath.Join(directory, "profile.yaml")
	content := `schema_version: 2
vsphere_endpoint: secret-endpoint-canary.example.test
vsphere_insecure_connection: false
vsphere_datacenter: DC0
vsphere_cluster: cluster0
vsphere_datastore: datastore
vsphere_folder: templates
vsphere_resource_pool: ""
validation_lock_vm: /DC0/vm/Infrastructure/packer-validation-lock-v3
build_username: packer
ansible_username: ansible
`
	if err := os.WriteFile(profile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return []string{"plan", "--candidate", "linux-rhel-10.2-candidate-20260809T120000Z-run-1", "--profile-file", profile, "--network", "validation", "--validation-folder", "validation-clones", "--evidence-file", filepath.Join(directory, "evidence.json"), "--timeout", "5m"}
}

func TestPlanRejectsLegacyRHEL101Candidate(t *testing.T) {
	arguments := planArguments(t)
	arguments[2] = "linux-rhel-10.1-candidate-20260809T120000Z-run-1"
	status, output := invoke(t, arguments...)
	if status != 2 || !strings.Contains(output, "only RHEL 10.2 candidates are supported") {
		t.Fatalf("status = %d, output = %s", status, output)
	}
}

func TestPlanIsOfflineAndRedacted(t *testing.T) {
	arguments := planArguments(t)
	t.Setenv("PKR_VAR_vsphere_password", "password-secret-canary")
	status, output := invoke(t, arguments...)
	if status != 0 {
		t.Fatalf("status = %d, output = %s", status, output)
	}
	for _, expected := range []string{`"candidate":"linux-rhel-10.2-candidate-20260809T120000Z-run-1"`, `"golden":"linux-rhel-10.2-golden"`} {
		if !strings.Contains(output, expected) {
			t.Fatalf("plan omitted %s: %s", expected, output)
		}
	}
	for _, secret := range []string{"password-secret-canary", "secret-endpoint-canary", "profile.yaml"} {
		if strings.Contains(output, secret) {
			t.Fatalf("plan leaked %q", secret)
		}
	}
	evidence := ""
	for index, argument := range arguments {
		if argument == "--evidence-file" {
			evidence = arguments[index+1]
		}
	}
	if _, err := os.Stat(evidence); !os.IsNotExist(err) {
		t.Fatal("plan wrote evidence")
	}
}

func TestRunRequiresExecuteBeforeCredentials(t *testing.T) {
	arguments := planArguments(t)
	arguments[0] = "run"
	status, output := invoke(t, arguments...)
	if status != 2 || !strings.Contains(output, "execution_confirmation_required") {
		t.Fatalf("status = %d, output = %s", status, output)
	}
}

func TestStaticModeIsExplicitlyRejected(t *testing.T) {
	arguments := append(planArguments(t), "--network-mode", "static")
	status, output := invoke(t, arguments...)
	if status != 2 || !strings.Contains(output, "static CustomizeVM validation is pending") {
		t.Fatalf("status = %d, output = %s", status, output)
	}
}
