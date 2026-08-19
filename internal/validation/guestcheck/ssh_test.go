package guestcheck

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func validResult(key string) Result {
	account := Account{Locked: true, Expired: true, NoLogin: true, NoKeys: true, NoSudo: true}
	return Result{CloudInitStatus: "done", CloudID: "vmware", CloudInitVersion: "24.4", DataSourceVMware: true, InstanceID: "instance", Hostname: "host", GuestIPv4: "192.0.2.10", SelectedMAC: "00:50:56:aa:bb:cc", VMToolsActive: true, ValidationPasswordLock: true, ValidationSudo: true, AuthorizedKeyFingerprint: key, Build: account, Ansible: account, MachineIDValid: true, MachineIDHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", DBusMachineIDSymlink: true, SealAttestationValid: true, SealAttestationHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
}

func sshServer(t *testing.T, userKey ssh.PublicKey, output []byte, hang bool) (string, string, *int) {
	t.Helper()
	host := signer(t)
	authentications := 0
	configuration := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		authentications++
		if string(key.Marshal()) != string(userKey.Marshal()) {
			return nil, ssh.ErrNoAuth
		}
		return nil, nil
	}}
	configuration.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		server, channels, requests, err := ssh.NewServerConn(connection, configuration)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		for channelRequest := range channels {
			channel, requests, err := channelRequest.Accept()
			if err != nil {
				return
			}
			go func() {
				defer channel.Close()
				for request := range requests {
					if request.Type != "exec" {
						request.Reply(false, nil)
						continue
					}
					request.Reply(true, nil)
					_, _ = io.ReadAll(channel)
					if hang {
						time.Sleep(time.Second)
						return
					}
					_, _ = channel.Write(output)
					_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					return
				}
			}()
		}
	}()
	return listener.Addr().String(), ssh.FingerprintSHA256(host.PublicKey()), &authentications
}

func TestRunnerPinsHostAndUsesPublicKey(t *testing.T) {
	user := signer(t)
	payload, _ := json.Marshal(validResult(ssh.FingerprintSHA256(user.PublicKey())))
	address, hostFingerprint, authentications := sshServer(t, user.PublicKey(), payload, false)
	runner := &Runner{User: "validator", Signer: user, DialTimeout: time.Second}
	result, err := runner.Run(context.Background(), address, []byte("fixed script"))
	if err != nil {
		t.Fatal(err)
	}
	if runner.HostKeyFingerprint() != hostFingerprint {
		t.Fatalf("host fingerprint = %q", runner.HostKeyFingerprint())
	}
	if *authentications != 1 {
		t.Fatalf("public key authentications = %d", *authentications)
	}
	if err := result.Validate("instance", "host", "192.0.2.10", "00:50:56:aa:bb:cc", ssh.FingerprintSHA256(user.PublicKey())); err != nil {
		t.Fatal(err)
	}
}

func TestRunnerRejectsChangedHostKey(t *testing.T) {
	user := signer(t)
	address, _, _ := sshServer(t, user.PublicKey(), []byte(`{}`), false)
	runner := &Runner{User: "validator", Signer: user, DialTimeout: time.Second, HostKey: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	if _, err := runner.Run(context.Background(), address, []byte("script")); err == nil {
		t.Fatal("Run() accepted changed host key")
	}
}

func TestRunnerRejectsMalformedAndOversizeJSON(t *testing.T) {
	for _, test := range []struct {
		name   string
		output []byte
	}{{"malformed", []byte(`{"bad":`)}, {"nested duplicate", []byte(`{"build_account":{"locked":true,"locked":true}}`)}, {"oversize", make([]byte, maxOutput+1)}} {
		t.Run(test.name, func(t *testing.T) {
			user := signer(t)
			address, _, _ := sshServer(t, user.PublicKey(), test.output, false)
			runner := &Runner{User: "validator", Signer: user, DialTimeout: time.Second}
			if _, err := runner.Run(context.Background(), address, []byte("script")); err == nil {
				t.Fatal("Run() accepted invalid output")
			}
		})
	}
}

func TestRunnerTimeout(t *testing.T) {
	user := signer(t)
	address, _, _ := sshServer(t, user.PublicKey(), nil, true)
	runner := &Runner{User: "validator", Signer: user, DialTimeout: time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := runner.Run(ctx, address, []byte("script")); err == nil {
		t.Fatal("Run() ignored timeout")
	}
}

func TestRunnerHandshakeStall(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err == nil {
			defer connection.Close()
			time.Sleep(time.Second)
		}
	}()
	user := signer(t)
	runner := &Runner{User: "validator", Signer: user, DialTimeout: time.Second, HandshakeTimeout: 20 * time.Millisecond}
	if _, err := runner.Run(context.Background(), listener.Addr().String(), []byte("script")); err == nil {
		t.Fatal("Run() ignored handshake stall")
	}
}

func TestRunnerNewSessionStall(t *testing.T) {
	user := signer(t)
	host := signer(t)
	configuration := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	configuration.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		server, _, requests, err := ssh.NewServerConn(connection, configuration)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		time.Sleep(time.Second)
	}()
	runner := &Runner{User: "validator", Signer: user, DialTimeout: time.Second, HandshakeTimeout: time.Second, SessionTimeout: 20 * time.Millisecond}
	if _, err := runner.Run(context.Background(), listener.Addr().String(), []byte("script")); err == nil {
		t.Fatal("Run() ignored NewSession stall")
	}
}
