package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	validation "github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/config"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/guestcheck"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/naming"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/securefile"
	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/vsphere"
)

type arguments struct {
	candidate, profileFile, network, folder, evidenceFile, nicLabel, networkMode string
	staticAddress, staticGateway                                                 string
	timeout                                                                      time.Duration
	execute, allowInsecure                                                       bool
}

func main() { os.Exit(run(os.Args[1:])) }

func run(argv []string) int {
	if len(argv) == 0 || (argv[0] != "plan" && argv[0] != "run") {
		emit(false, "invalid_cli", "usage: validate-template plan|run [options]", nil)
		return 2
	}
	mode := argv[0]
	args, err := parse(mode, argv[1:])
	if err != nil {
		emit(false, "invalid_cli", err.Error(), nil)
		return 2
	}
	candidate, err := naming.Parse(args.candidate)
	if err != nil {
		emit(false, "invalid_candidate", err.Error(), nil)
		return 2
	}
	profile, err := config.Load(args.profileFile)
	if err != nil {
		emit(false, "invalid_profile", "profile validation failed", nil)
		return 2
	}
	if err := safeInventoryArguments(args.network, args.folder, args.nicLabel); err != nil {
		emit(false, "invalid_inventory_target", err.Error(), nil)
		return 2
	}
	profile.Folder = args.folder
	if err := validateEvidenceTarget(args.evidenceFile); err != nil {
		emit(false, "unsafe_evidence_path", err.Error(), nil)
		return 2
	}
	if profile.Insecure && !args.allowInsecure {
		emit(false, "insecure_confirmation_required", "profile enables insecure vSphere TLS; --allow-insecure-vsphere is required", nil)
		return 2
	}
	if !profile.Insecure && args.allowInsecure {
		emit(false, "invalid_cli", "--allow-insecure-vsphere requires the profile setting", nil)
		return 2
	}
	if mode == "plan" {
		emit(true, "planned", "no provider contact; run requires --execute and sequentially creates then destroys two clones", map[string]any{"candidate": candidate.Name, "golden": candidate.Golden, "network_mode": "dhcp", "provider_contact": false, "mutations": false, "timeout_seconds": int(args.timeout.Seconds())})
		return 0
	}
	if !args.execute {
		emit(false, "execution_confirmation_required", "run requires --execute", nil)
		return 2
	}
	username, password, err := config.Credentials()
	if err != nil {
		emit(false, "missing_credentials", "vSphere credentials are required through PKR_VAR environment variables", nil)
		return 2
	}
	endpoint, err := profile.URL(username, password)
	if err != nil {
		clearSensitiveEnvironment()
		emit(false, "invalid_endpoint", "profile endpoint is invalid", nil)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, args.timeout)
	defer cancel()
	provider, err := vsphere.New(ctx, endpoint, profile.Insecure, profile)
	password = ""
	username = ""
	endpoint.User = nil
	clearSensitiveEnvironment()
	if err != nil {
		emit(false, "provider_connection_failed", "vSphere connection failed", nil)
		return 1
	}
	defer func() {
		closeCtx, closeCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer closeCancel()
		_ = provider.Close(closeCtx)
	}()
	sshRunner := &guestcheck.Runner{User: "template-validator", DialTimeout: 10 * time.Second}
	nonce, err := nonce()
	if err != nil {
		emit(false, "nonce_failed", "validation nonce generation failed", nil)
		return 1
	}
	document, err := (validation.Runner{Provider: provider, SSH: sshRunner}).Run(ctx, validation.Options{Candidate: candidate, Profile: profile, Network: args.network, EvidenceFile: args.evidenceFile, NICLabel: args.nicLabel, Timeout: args.timeout, Nonce: nonce})
	if err != nil {
		code := classify(err)
		message := "validation failed; no promotable evidence was written"
		if code == "cleanup_unverified" {
			message = "validation failed and clone absence is unverified; use the cleanup recovery record"
		}
		emit(false, code, message, nil)
		return 1
	}
	emit(true, "validated", "candidate validated and exact clone absence verified", map[string]any{"candidate": document.Candidate, "cleanup": document.Cleanup, "evidence_schema": document.SchemaVersion})
	return 0
}

func parse(mode string, argv []string) (arguments, error) {
	var result arguments
	set := flag.NewFlagSet(mode, flag.ContinueOnError)
	set.SetOutput(ioDiscard{})
	set.StringVar(&result.candidate, "candidate", "", "exact candidate")
	set.StringVar(&result.profileFile, "profile-file", "", "external profile")
	set.StringVar(&result.network, "network", "", "exact network")
	set.StringVar(&result.folder, "validation-folder", "", "exact folder")
	set.StringVar(&result.evidenceFile, "evidence-file", "", "absolute evidence path")
	set.StringVar(&result.nicLabel, "nic-label", "", "exact NIC label")
	set.StringVar(&result.networkMode, "network-mode", "dhcp", "dhcp only")
	set.StringVar(&result.staticAddress, "ipv4-address", "", "unsupported static address")
	set.StringVar(&result.staticGateway, "ipv4-gateway", "", "unsupported static gateway")
	set.DurationVar(&result.timeout, "timeout", 20*time.Minute, "overall timeout")
	set.BoolVar(&result.execute, "execute", false, "allow provider mutations")
	set.BoolVar(&result.allowInsecure, "allow-insecure-vsphere", false, "confirm insecure profile TLS")
	if err := set.Parse(argv); err != nil || set.NArg() != 0 {
		return result, fmt.Errorf("command line is invalid")
	}
	if result.candidate == "" || result.profileFile == "" || result.network == "" || result.folder == "" || result.evidenceFile == "" {
		return result, fmt.Errorf("candidate, profile, network, validation folder, and evidence file are required")
	}
	if result.networkMode != "dhcp" || result.staticAddress != "" || result.staticGateway != "" {
		return result, fmt.Errorf("static CustomizeVM validation is pending; only DHCP is supported")
	}
	if result.timeout < 5*time.Minute || result.timeout > 60*time.Minute {
		return result, fmt.Errorf("timeout must be between 5m and 60m")
	}
	if mode == "plan" && result.execute {
		return result, fmt.Errorf("plan does not accept --execute")
	}
	return result, nil
}

func validateEvidenceTarget(path string) error {
	return securefile.CheckNewTarget(path)
}
func safeInventoryArguments(values ...string) error {
	for _, value := range values {
		if value == "" {
			continue
		}
		if value != strings.TrimSpace(value) || len(value) > 255 || strings.ContainsAny(value, "*?[]\\\x00\r\n") || strings.Contains(value, "//") {
			return fmt.Errorf("inventory target is not exact")
		}
		for _, component := range strings.Split(value, "/") {
			if component == "." || component == ".." {
				return fmt.Errorf("inventory target is not exact")
			}
		}
	}
	return nil
}
func clearSensitiveEnvironment() {
	for _, item := range os.Environ() {
		key, _, _ := strings.Cut(item, "=")
		if strings.HasPrefix(key, "GOVC_") || strings.HasPrefix(key, "INFISICAL_") || key == "PKR_VAR_vsphere_username" || key == "PKR_VAR_vsphere_password" {
			_ = os.Unsetenv(key)
		}
	}
}
func emit(ok bool, status, message string, details map[string]any) {
	payload := map[string]any{"ok": ok, "status": status, "message": message}
	if details != nil {
		payload["plan"] = details
	}
	encoded, _ := json.Marshal(payload)
	fmt.Println(string(encoded))
}
func classify(err error) string {
	if strings.Contains(err.Error(), "cleanup_unverified") {
		return "cleanup_unverified"
	}
	return "validation_failed"
}
func nonce() (string, error) {
	value := make([]byte, 4)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", value), nil
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
