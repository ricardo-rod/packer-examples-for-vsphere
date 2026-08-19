package guestinfo

import (
	"encoding/base64"
	"fmt"
	"net"
	"strings"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"gopkg.in/yaml.v3"
)

type Entry struct {
	Key   string
	Value string
}

type metadata struct {
	InstanceID    string  `yaml:"instance-id"`
	LocalHostname string  `yaml:"local-hostname"`
	Network       network `yaml:"network"`
}

type network struct {
	Version   int                 `yaml:"version"`
	Ethernets map[string]ethernet `yaml:"ethernets"`
}

type ethernet struct {
	Match match `yaml:"match"`
	DHCP4 bool  `yaml:"dhcp4"`
	DHCP6 bool  `yaml:"dhcp6"`
}

type match struct {
	MACAddress string `yaml:"macaddress"`
}

type userData struct {
	Users             []user             `yaml:"users"`
	DisableRoot       bool               `yaml:"disable_root"`
	SSHPasswordAuth   bool               `yaml:"ssh_pwauth"`
	PublishSSHHostKey sshPublishHostkeys `yaml:"ssh_publish_hostkeys"`
	WriteFiles        []writeFile        `yaml:"write_files"`
}

type writeFile struct {
	Path        string `yaml:"path"`
	Owner       string `yaml:"owner"`
	Permissions string `yaml:"permissions"`
	Content     string `yaml:"content"`
}
type expectation struct {
	AnsibleUsername          string `json:"ansible_username"`
	BuildUsername            string `json:"build_username"`
	Hostname                 string `json:"hostname"`
	InstanceID               string `json:"instance_id"`
	MAC                      string `json:"mac"`
	ValidationKeyFingerprint string `json:"validation_key_fingerprint"`
	ValidationUsername       string `json:"validation_username"`
}

type sshPublishHostkeys struct {
	Enabled bool `yaml:"enabled"`
}

type user struct {
	Name              string   `yaml:"name"`
	Groups            []string `yaml:"groups"`
	LockPasswd        bool     `yaml:"lock_passwd"`
	Shell             string   `yaml:"shell"`
	Sudo              string   `yaml:"sudo"`
	SSHAuthorizedKeys []string `yaml:"ssh_authorized_keys"`
}

func Build(instanceID, hostname, mac, username, publicKey, keyFingerprint, buildUsername, ansibleUsername string) ([]Entry, error) {
	if instanceID == "" || hostname == "" || len(hostname) > 63 || username == "" || strings.ContainsAny(instanceID+hostname+username, "\r\n\x00") {
		return nil, fmt.Errorf("GuestInfo identity is invalid")
	}
	hardware, err := net.ParseMAC(mac)
	if err != nil || len(hardware) != 6 {
		return nil, fmt.Errorf("NIC MAC address is invalid")
	}
	meta := metadata{
		InstanceID: instanceID, LocalHostname: hostname,
		Network: network{Version: 2, Ethernets: map[string]ethernet{"validation0": {
			Match: match{MACAddress: strings.ToLower(hardware.String())}, DHCP4: true, DHCP6: false,
		}}},
	}
	expectationJSON, err := canonicaljson.Marshal(expectation{AnsibleUsername: ansibleUsername, BuildUsername: buildUsername, Hostname: hostname, InstanceID: instanceID, MAC: strings.ToLower(hardware.String()), ValidationKeyFingerprint: keyFingerprint, ValidationUsername: username})
	if err != nil {
		return nil, fmt.Errorf("marshal expectation: %w", err)
	}
	users := userData{
		DisableRoot: true, SSHPasswordAuth: false, PublishSSHHostKey: sshPublishHostkeys{Enabled: false},
		Users:      []user{{Name: username, Groups: []string{"wheel"}, LockPasswd: true, Shell: "/bin/bash", Sudo: "ALL=(ALL) NOPASSWD:ALL", SSHAuthorizedKeys: []string{publicKey}}},
		WriteFiles: []writeFile{{Path: "/run/packer-validation/expectation.json", Owner: "root:root", Permissions: "0600", Content: string(expectationJSON)}},
	}
	metadataYAML, err := yaml.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("marshal metadata: %w", err)
	}
	userYAML, err := yaml.Marshal(users)
	if err != nil {
		return nil, fmt.Errorf("marshal user data: %w", err)
	}
	userYAML = append([]byte("#cloud-config\n"), userYAML...)
	if len(metadataYAML) > 8*1024 || len(userYAML) > 16*1024 {
		return nil, fmt.Errorf("GuestInfo raw payload exceeds bound")
	}
	if base64.StdEncoding.EncodedLen(len(metadataYAML))+base64.StdEncoding.EncodedLen(len(userYAML)) > 32*1024 {
		return nil, fmt.Errorf("GuestInfo encoded payload exceeds bound")
	}
	return []Entry{
		{Key: "guestinfo.metadata", Value: base64.StdEncoding.EncodeToString(metadataYAML)},
		{Key: "guestinfo.metadata.encoding", Value: "base64"},
		{Key: "guestinfo.userdata", Value: base64.StdEncoding.EncodeToString(userYAML)},
		{Key: "guestinfo.userdata.encoding", Value: "base64"},
	}, nil
}
