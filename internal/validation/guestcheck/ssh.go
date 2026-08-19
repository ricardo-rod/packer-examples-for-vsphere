package guestcheck

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/canonicaljson"
	"golang.org/x/crypto/ssh"
)

const maxOutput = 16 * 1024

type Account struct {
	Locked  bool `json:"locked"`
	Expired bool `json:"expired"`
	NoLogin bool `json:"nologin"`
	NoKeys  bool `json:"no_authorized_keys"`
	NoSudo  bool `json:"no_sudo"`
}

type Result struct {
	CloudInitStatus          string  `json:"cloud_init_status"`
	CloudID                  string  `json:"cloud_id"`
	CloudInitVersion         string  `json:"cloud_init_version"`
	DataSourceVMware         bool    `json:"datasource_vmware_available"`
	InstanceID               string  `json:"instance_id"`
	Hostname                 string  `json:"hostname"`
	GuestIPv4                string  `json:"guest_ipv4"`
	SelectedMAC              string  `json:"selected_nic_mac"`
	VMToolsActive            bool    `json:"vmtools_active"`
	ValidationPasswordLock   bool    `json:"validation_password_locked"`
	ValidationSudo           bool    `json:"validation_sudo"`
	AuthorizedKeyFingerprint string  `json:"authorized_key_fingerprint"`
	Build                    Account `json:"build_account"`
	Ansible                  Account `json:"ansible_account"`
	MachineIDValid           bool    `json:"machine_id_valid"`
	MachineIDHash            string  `json:"machine_id_sha256"`
	DBusMachineIDSymlink     bool    `json:"dbus_machine_id_symlink"`
	SealAttestationValid     bool    `json:"seal_attestation_valid"`
	SealAttestationHash      string  `json:"seal_attestation_sha256"`
}

func (r Result) Validate(instanceID, hostname, ip, mac, keyFingerprint string) error {
	hash := regexp.MustCompile(`^[a-f0-9]{64}$`)
	if r.CloudInitStatus != "done" || r.CloudID != "vmware" || !r.DataSourceVMware || !r.VMToolsActive || r.InstanceID != instanceID || r.Hostname != hostname || r.GuestIPv4 != ip {
		return fmt.Errorf("guest bootstrap validation failed")
	}
	if !strings.EqualFold(r.SelectedMAC, mac) {
		return fmt.Errorf("selected NIC MAC mismatch")
	}
	var major, minor int
	if _, err := fmt.Sscanf(r.CloudInitVersion, "%d.%d", &major, &minor); err != nil || major < 21 || (major == 21 && minor < 3) {
		return fmt.Errorf("cloud-init version is below 21.3")
	}
	if r.AuthorizedKeyFingerprint != keyFingerprint || !r.ValidationPasswordLock || !r.ValidationSudo {
		return fmt.Errorf("validation account is not key-only with sudo")
	}
	accounts := []Account{r.Build, r.Ansible}
	for _, account := range accounts {
		if !account.Locked || !account.Expired || !account.NoLogin || !account.NoKeys || !account.NoSudo {
			return fmt.Errorf("build account sealing validation failed")
		}
	}
	if !r.MachineIDValid || !r.DBusMachineIDSymlink || !r.SealAttestationValid || !hash.MatchString(r.MachineIDHash) || !hash.MatchString(r.SealAttestationHash) {
		return fmt.Errorf("machine identity or sealing attestation validation failed")
	}
	return nil
}

type Runner struct {
	User             string
	Signer           ssh.Signer
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	SessionTimeout   time.Duration
	RunTimeout       time.Duration
	HostKey          string
}

func (r *Runner) HostKeyFingerprint() string  { return r.HostKey }
func (r *Runner) SetSigner(signer ssh.Signer) { r.Signer = signer }
func (r *Runner) ResetHostKey()               { r.HostKey = "" }

func (r *Runner) Run(ctx context.Context, address string, script []byte) (Result, error) {
	if r.Signer == nil || r.User == "" {
		return Result{}, fmt.Errorf("SSH identity is missing")
	}
	dialer := net.Dialer{Timeout: r.DialTimeout}
	var connection net.Conn
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		connection, err = dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			break
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				return Result{}, fmt.Errorf("SSH dial failed: %w", ctx.Err())
			case <-time.After(2 * time.Second):
			}
		}
	}
	if err != nil {
		return Result{}, fmt.Errorf("SSH dial failed after bounded retries: %w", err)
	}
	defer connection.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopClose()
	callback := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if r.HostKey == "" {
			r.HostKey = fingerprint
			return nil
		}
		if r.HostKey != fingerprint {
			return fmt.Errorf("SSH host key changed")
		}
		return nil
	}
	handshakeTimeout := r.HandshakeTimeout
	if handshakeTimeout == 0 {
		handshakeTimeout = 10 * time.Second
	}
	_ = connection.SetDeadline(time.Now().Add(handshakeTimeout))
	clientConnection, channels, requests, err := ssh.NewClientConn(connection, address, &ssh.ClientConfig{
		User: r.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(r.Signer)}, HostKeyCallback: callback, Timeout: r.DialTimeout,
	})
	if err != nil {
		return Result{}, fmt.Errorf("SSH handshake failed: %w", err)
	}
	client := ssh.NewClient(clientConnection, channels, requests)
	defer client.Close()
	sessionTimeout := r.SessionTimeout
	if sessionTimeout == 0 {
		sessionTimeout = 10 * time.Second
	}
	_ = connection.SetDeadline(time.Now().Add(sessionTimeout))
	session, err := client.NewSession()
	if err != nil {
		return Result{}, fmt.Errorf("SSH session failed: %w", err)
	}
	defer session.Close()
	var stdout, stderr limitedBuffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	session.Stdin = bytes.NewReader(script)
	runTimeout := r.RunTimeout
	if runTimeout == 0 {
		runTimeout = 2 * time.Minute
	}
	_ = connection.SetDeadline(time.Now().Add(runTimeout))
	done := make(chan error, 1)
	go func() { done <- session.Run("sudo -n python3 -") }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return Result{}, fmt.Errorf("SSH validation timed out: %w", ctx.Err())
	case err := <-done:
		if err != nil {
			return Result{}, fmt.Errorf("guest validation command failed")
		}
	}
	if stdout.overflow || stderr.overflow {
		return Result{}, fmt.Errorf("guest validation output exceeded limit")
	}
	var result Result
	if err := canonicaljson.DecodeStrict(stdout.Bytes(), maxOutput, &result); err != nil {
		return Result{}, fmt.Errorf("guest returned invalid JSON: %w", err)
	}
	return result, nil
}

type limitedBuffer struct {
	bytes.Buffer
	overflow bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := maxOutput - b.Len()
	if remaining <= 0 {
		b.overflow = true
		return original, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		b.overflow = true
	}
	_, _ = b.Buffer.Write(p)
	return original, nil
}

func Script() []byte { return []byte(validationScript) }

const validationScript = `import grp, hashlib, importlib, ipaddress, json, os, pathlib, pwd, re, spwd, stat, subprocess
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}
def run(args, allowed=(0,)):
    result=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30,env=ENV,check=False)
    if result.returncode not in allowed: raise RuntimeError("probe failed")
    return result
def sudo_denied(name,listing):
    denied=re.fullmatch(rf"sudo: User {re.escape(name)} is not allowed to run sudo on [A-Za-z0-9._-]+\.\n?",listing.stderr)
    return listing.returncode==1 and listing.stdout=="" and denied is not None
expect_path=pathlib.Path("/run/packer-validation/expectation.json")
info=expect_path.stat()
if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1: raise RuntimeError("unsafe expectation")
expect=json.loads(expect_path.read_text(encoding="utf-8"))
expected_fields={"ansible_username","build_username","hostname","instance_id","mac","validation_key_fingerprint","validation_username"}
if set(expect) != expected_fields or not all(isinstance(value,str) for value in expect.values()): raise RuntimeError("invalid expectation")
cloud=json.loads(run(["cloud-init","status","--wait","--format","json"]).stdout)
if cloud.get("status") != "done" or cloud.get("errors") != [] or cloud.get("recoverable_errors",[]) != []: raise RuntimeError("cloud-init failed")
if run(["cloud-id"]).stdout.strip() != "vmware": raise RuntimeError("wrong datasource")
version_probe=run(["cloud-init","--version"])
version_output=version_probe.stdout+version_probe.stderr
match=re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b",version_output)
if not match: raise RuntimeError("invalid cloud-init version")
importlib.import_module("cloudinit.sources.DataSourceVMware")
if run(["systemctl","is-active","vmtoolsd"]).stdout.strip() != "active": raise RuntimeError("vmtools inactive")
instance_id=run(["cloud-init","query","instance_id"]).stdout.strip()
hostname=run(["hostname"]).stdout.strip()
if instance_id != expect["instance_id"] or hostname != expect["hostname"]: raise RuntimeError("identity mismatch")
interfaces=[entry.parent.name for entry in pathlib.Path("/sys/class/net").glob("*/address") if entry.read_text().strip().lower()==expect["mac"].lower()]
if len(interfaces)!=1: raise RuntimeError("MAC is absent or ambiguous")
ip_data=json.loads(run(["ip","-j","-4","addr","show","dev",interfaces[0]]).stdout)
addresses=[]
for device in ip_data:
    for address in device.get("addr_info",[]):
        if address.get("family")=="inet" and address.get("scope")=="global":
            parsed=ipaddress.ip_address(address.get("local",""))
            if not parsed.is_loopback and not parsed.is_link_local: addresses.append(str(parsed))
if len(set(addresses))!=1: raise RuntimeError("IPv4 is absent or ambiguous")
guest_ip=addresses[0]
def account(name):
    entry=pwd.getpwnam(name); shadow=spwd.getspnam(name)
    no_keys=all(not path.exists() or path.stat().st_size==0 for path in (pathlib.Path(entry.pw_dir)/".ssh/authorized_keys",pathlib.Path(entry.pw_dir)/".ssh/authorized_keys2"))
    memberships={group.gr_name for group in grp.getgrall() if name in group.gr_mem or group.gr_gid==entry.pw_gid}
    listing=run(["sudo","-n","-l","-U",name],allowed=(0,1))
    no_grants=sudo_denied(name,listing)
    return {"locked":shadow.sp_pwdp.startswith("!"),"expired":shadow.sp_expire==1,"nologin":entry.pw_shell.endswith(("/nologin","/false")),"no_authorized_keys":no_keys,"no_sudo":not pathlib.Path("/etc/sudoers.d",name).exists() and not memberships.intersection({"sudo","wheel"}) and no_grants}
validation=pwd.getpwnam(expect["validation_username"]); validation_shadow=spwd.getspnam(expect["validation_username"])
fingerprint_output=run(["ssh-keygen","-lf",str(pathlib.Path(validation.pw_dir)/".ssh/authorized_keys"),"-E","sha256"]).stdout.strip().splitlines()
if len(fingerprint_output)!=1: raise RuntimeError("validation key ambiguity")
fingerprint=fingerprint_output[0].split()[1]
if fingerprint != expect["validation_key_fingerprint"]: raise RuntimeError("validation key mismatch")
sshd=dict(line.split(None,1) for line in run(["sshd","-T"]).stdout.splitlines() if " " in line)
if sshd.get("passwordauthentication")!="no" or sshd.get("permitrootlogin") not in {"no","prohibit-password","without-password"}: raise RuntimeError("unsafe sshd policy")
if pathlib.Path("/usr/bin/sshpass").exists() or pathlib.Path("/bin/sshpass").exists(): raise RuntimeError("sshpass present")
for root in (pathlib.Path("/root/.ssh"),*pathlib.Path("/home").glob("*/.ssh")):
    if root.exists():
        for item in root.iterdir():
            if item.is_file() and b"PRIVATE KEY" in item.read_bytes()[:4096]: raise RuntimeError("private key present")
machine_id=pathlib.Path("/etc/machine-id").read_text().strip()
if not re.fullmatch(r"[a-f0-9]{32}",machine_id): raise RuntimeError("invalid machine-id")
dbus=pathlib.Path("/var/lib/dbus/machine-id")
if not dbus.is_symlink() or os.readlink(dbus)!="/etc/machine-id": raise RuntimeError("invalid dbus linkage")
attestation={"bootstrap":"cloud-init-vmware","credentials":"removed","platform":"linux","schema_version":1,"status":"sealed"}
attestation_raw=pathlib.Path("/var/lib/image-sealing/attestation.json").read_text().strip()
if json.loads(attestation_raw)!=attestation: raise RuntimeError("invalid attestation")
result={"cloud_init_status":"done","cloud_id":"vmware","cloud_init_version":match.group(1),"datasource_vmware_available":True,"instance_id":instance_id,"hostname":hostname,"guest_ipv4":guest_ip,"selected_nic_mac":expect["mac"].lower(),"vmtools_active":True,"validation_password_locked":validation_shadow.sp_pwdp.startswith("!"),"validation_sudo":True,"authorized_key_fingerprint":fingerprint,"build_account":account(expect["build_username"]),"ansible_account":account(expect["ansible_username"]),"machine_id_valid":True,"machine_id_sha256":hashlib.sha256(machine_id.encode()).hexdigest(),"dbus_machine_id_symlink":True,"seal_attestation_valid":True,"seal_attestation_sha256":hashlib.sha256(json.dumps(attestation,separators=(",",":"),sort_keys=True).encode()).hexdigest()}
print(json.dumps(result,separators=(",",":"),sort_keys=True))
`
