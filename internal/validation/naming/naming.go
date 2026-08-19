package naming

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const Golden = "linux-rhel-10.2-golden"

const (
	maxCloneBytes = 79
	maxNonceBytes = 13
)

var candidatePattern = regexp.MustCompile(`^(linux-rhel-10\.2)-candidate-(\d{8}T\d{6}Z)-([A-Za-z0-9][A-Za-z0-9._-]{0,63})$`)
var clonePattern = regexp.MustCompile(`^r102-v-([a-f0-9]{40})-(\d{8}t\d{6}z)-([a-f0-9]{8,13})$`)
var hostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?$`)
var noncePattern = regexp.MustCompile(`^[A-Fa-f0-9]{8,13}$`)

type Candidate struct {
	Name      string
	Base      string
	Timestamp string
	RunID     string
	Golden    string
}

func Parse(value string) (Candidate, error) {
	if len(value) > 255 {
		return Candidate{}, fmt.Errorf("candidate name is invalid")
	}
	match := candidatePattern.FindStringSubmatch(value)
	if match == nil {
		return Candidate{}, fmt.Errorf("only RHEL 10.2 candidates are supported")
	}
	if _, err := time.Parse("20060102T150405Z", match[2]); err != nil {
		return Candidate{}, fmt.Errorf("candidate timestamp is invalid")
	}
	return Candidate{Name: value, Base: match[1], Timestamp: match[2], RunID: match[3], Golden: Golden}, nil
}

func Clone(candidate Candidate, now time.Time, nonce string) (string, string, error) {
	parsed, err := Parse(candidate.Name)
	if err != nil || parsed != candidate {
		return "", "", fmt.Errorf("clone candidate is invalid")
	}
	if now.IsZero() || !noncePattern.MatchString(nonce) {
		return "", "", fmt.Errorf("clone nonce is invalid")
	}
	clean := strings.ToLower(nonce)
	suffix := strings.ToLower(now.UTC().Format("20060102t150405z")) + "-" + clean
	digest := sha256.Sum256([]byte(candidate.Name))
	// Forty hex characters retain 160 digest bits while leaving one byte for the control suffix.
	clone := "r102-v-" + hex.EncodeToString(digest[:])[:40] + "-" + suffix
	host := "rhel102-val-" + suffix
	if len(clone) == 0 || len(clone) > maxCloneBytes-1 || len(host) == 0 || len(host) > 62 {
		return "", "", fmt.Errorf("derived validation identity is too long")
	}
	return clone, host, nil
}

func Control(validationName, validationHostname string) (string, string, error) {
	if !clonePattern.MatchString(validationName) || !hostnamePattern.MatchString(validationHostname) {
		return "", "", fmt.Errorf("validation identity is invalid")
	}
	controlName := validationName + "c"
	controlHostname := validationHostname + "c"
	if len(controlName) == 0 || len(controlName) > maxCloneBytes || len(controlHostname) == 0 || len(controlHostname) > 63 {
		return "", "", fmt.Errorf("derived control identity is too long")
	}
	return controlName, controlHostname, nil
}

func VerifyClones(candidateName, startedAt, validationName, controlName string) error {
	candidate, err := Parse(candidateName)
	if err != nil {
		return fmt.Errorf("clone candidate binding is invalid")
	}
	started, err := time.Parse("20060102T150405Z", startedAt)
	if err != nil {
		return fmt.Errorf("clone start binding is invalid")
	}
	match := clonePattern.FindStringSubmatch(validationName)
	if match == nil || len(validationName) == 0 || len(validationName) > maxCloneBytes || len(controlName) == 0 || len(controlName) > maxCloneBytes {
		return fmt.Errorf("clone identity is invalid")
	}
	expected, hostname, err := Clone(candidate, started, match[3])
	if err != nil || expected != validationName {
		return fmt.Errorf("clone candidate binding is invalid")
	}
	expectedControl, _, err := Control(expected, hostname)
	if err != nil || expectedControl != controlName {
		return fmt.Errorf("control clone binding is invalid")
	}
	return nil
}
