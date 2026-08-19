package guestinfo

import (
	"encoding/base64"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestBuild(t *testing.T) {
	entries, err := Build("instance-1", "host-1", "00:50:56:aa:bb:cc", "validator", "ssh-ed25519 AAAA test", "SHA256:key", "packer", "ansible")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("entries = %d", len(entries))
	}
	decoded, err := base64.StdEncoding.DecodeString(entries[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	var metadata map[string]any
	if err := yaml.Unmarshal(decoded, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["instance-id"] != "instance-1" {
		t.Fatalf("metadata = %#v", metadata)
	}
	userData, _ := base64.StdEncoding.DecodeString(entries[2].Value)
	for _, required := range []string{"#cloud-config", "ssh_pwauth: false", "disable_root: true", "lock_passwd: true"} {
		if !strings.Contains(string(userData), required) {
			t.Fatalf("user data missing %q", required)
		}
	}
}

func TestBuildRejectsInvalidMAC(t *testing.T) {
	if _, err := Build("i", "h", "invalid", "u", "key", "fingerprint", "build", "ansible"); err == nil {
		t.Fatal("Build() accepted invalid MAC")
	}
}

func TestBuildRejectsOversizePayloadBeforeProviderMutation(t *testing.T) {
	key := "ssh-ed25519 " + strings.Repeat("A", 20*1024)
	if _, err := Build("instance", "host", "00:50:56:aa:bb:cc", "validator", key, "SHA256:key", "packer", "ansible"); err == nil {
		t.Fatal("Build() accepted oversize GuestInfo")
	}
}
