package launcher

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func newRSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testHostKeys(t *testing.T, confirm func(hostKeyChange) bool) *sshHostKeys {
	t.Helper()
	return &sshHostKeys{path: filepath.Join(t.TempDir(), "state", sshKnownHostsFileName), confirm: confirm}
}

func TestHostKeyIsRememberedAndThenRequired(t *testing.T) {
	asked := 0
	store := testHostKeys(t, func(hostKeyChange) bool { asked++; return false })
	first := newEd25519Signer(t).PublicKey()
	other := newEd25519Signer(t).PublicKey()

	if err := store.check("server.example.com:22", nil, first); err != nil {
		t.Fatalf("first connection refused: %v", err)
	}
	if err := store.check("server.example.com:22", nil, first); err != nil {
		t.Fatalf("same key refused on the second connection: %v", err)
	}
	if asked != 0 {
		t.Fatalf("the user was asked %d times although nothing changed", asked)
	}

	err := store.check("server.example.com:22", nil, other)
	if err == nil {
		t.Fatal("a different key was accepted")
	}
	if asked != 1 {
		t.Fatalf("the user was asked %d times about the changed key, want 1", asked)
	}
	if !strings.Contains(err.Error(), "has changed") {
		t.Fatalf("unhelpful error: %v", err)
	}
	// A refusal keeps the remembered key.
	if err := store.check("server.example.com:22", nil, first); err != nil {
		t.Fatalf("the remembered key stopped working after a refusal: %v", err)
	}
}

func TestAcceptedNewHostKeyReplacesTheOldOne(t *testing.T) {
	var seen hostKeyChange
	store := testHostKeys(t, func(change hostKeyChange) bool { seen = change; return true })
	first := newEd25519Signer(t).PublicKey()
	second := newEd25519Signer(t).PublicKey()

	if err := store.check("server.example.com:22", nil, first); err != nil {
		t.Fatal(err)
	}
	if err := store.check("server.example.com:22", nil, second); err != nil {
		t.Fatalf("the accepted key was refused: %v", err)
	}
	if seen.Host != "server.example.com:22" || len(seen.Remembered) != 1 || !sameKey(seen.Remembered[0], first) || !sameKey(seen.Offered, second) {
		t.Fatalf("the question did not describe the change: %+v", seen)
	}

	store.confirm = func(hostKeyChange) bool { return false }
	if err := store.check("server.example.com:22", nil, second); err != nil {
		t.Fatalf("the new key is not the remembered one: %v", err)
	}
	if err := store.check("server.example.com:22", nil, first); err == nil {
		t.Fatal("the replaced key is still accepted")
	}
}

func TestHostKeysAreKeptPerHostAndPort(t *testing.T) {
	store := testHostKeys(t, nil)
	keyA := newEd25519Signer(t).PublicKey()
	keyB := newEd25519Signer(t).PublicKey()
	keyC := newEd25519Signer(t).PublicKey()

	for address, key := range map[string]ssh.PublicKey{
		"server.example.com:22":   keyA,
		"server.example.com:2222": keyB,
		"other.example.com:22":    keyC,
	} {
		if err := store.check(address, nil, key); err != nil {
			t.Fatalf("%s: %v", address, err)
		}
	}
	// Same server under another spelling of its name.
	if err := store.check("SERVER.example.com:22", nil, keyA); err != nil {
		t.Fatalf("host names must compare without case: %v", err)
	}
	if err := store.check("server.example.com:2222", nil, keyA); err == nil {
		t.Fatal("the key of port 22 was accepted for port 2222")
	}
	if err := store.check("other.example.com:22", nil, keyA); err == nil {
		t.Fatal("the key of one host was accepted for another")
	}

	content, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	for _, want := range []string{"server.example.com ssh-ed25519 ", "[server.example.com]:2222 ssh-ed25519 ", "other.example.com ssh-ed25519 "} {
		if !strings.Contains(text, want) {
			t.Errorf("file lacks a line starting with %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "\n") != 3 {
		t.Errorf("expected three lines, got:\n%s", text)
	}
}

func TestHostCertificateIsComparedByItsKey(t *testing.T) {
	store := testHostKeys(t, nil)
	hostKey := newEd25519Signer(t).PublicKey()
	authority := newEd25519Signer(t)

	certificate := func(serial uint64) *ssh.Certificate {
		cert := &ssh.Certificate{
			Key:      hostKey,
			Serial:   serial,
			CertType: ssh.HostCert,
			KeyId:    "server",
			// x/crypto refuses to sign a certificate without principals.
			ValidPrincipals: []string{"server.example.com"},
			ValidBefore:     ssh.CertTimeInfinity,
		}
		if err := cert.SignCert(rand.Reader, authority); err != nil {
			t.Fatal(err)
		}
		return cert
	}

	if err := store.check("server.example.com:22", nil, certificate(1)); err != nil {
		t.Fatal(err)
	}
	if err := store.check("server.example.com:22", nil, certificate(2)); err != nil {
		t.Fatalf("a renewed certificate for the same key was treated as a change: %v", err)
	}
	if err := store.check("server.example.com:22", nil, hostKey); err != nil {
		t.Fatalf("the plain key behind the certificate was refused: %v", err)
	}
}

func TestUnreadableLinesAreIgnored(t *testing.T) {
	store := testHostKeys(t, nil)
	key := newEd25519Signer(t).PublicKey()
	if err := store.remember("server.example.com:22", key); err != nil {
		t.Fatal(err)
	}
	content, _ := os.ReadFile(store.path)
	damaged := "# a comment\n\nnot a line\nserver.example.com ssh-ed25519 !!!notbase64\n" + string(content)
	if err := os.WriteFile(store.path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := store.remembered("server.example.com:22"); len(got) != 1 || !sameKey(got[0], key) {
		t.Fatalf("expected the one valid key, got %d", len(got))
	}
}

func TestRememberedKeyTypeIsAskedForFirst(t *testing.T) {
	store := testHostKeys(t, nil)
	if got := store.algorithms("server.example.com:22"); got != nil {
		t.Fatalf("no preference expected before anything is remembered, got %v", got)
	}
	if err := store.remember("server.example.com:22", newRSASigner(t).PublicKey()); err != nil {
		t.Fatal(err)
	}
	algorithms := store.algorithms("server.example.com:22")
	firstOther := len(algorithms)
	lastRSA := -1
	for index, algorithm := range algorithms {
		if hostKeyTypeOf(algorithm) == ssh.KeyAlgoRSA {
			lastRSA = index
		} else if index < firstOther {
			firstOther = index
		}
	}
	if lastRSA < 0 || lastRSA > firstOther {
		t.Fatalf("RSA algorithms must come before all others: %v", algorithms)
	}
	for _, needed := range []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA256} {
		if !containsString(algorithms, needed) {
			t.Errorf("%s is missing from %v", needed, algorithms)
		}
	}
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func TestChangedKeyQuestion(t *testing.T) {
	change := hostKeyChange{
		Host:       "server.example.com:22",
		Remembered: []ssh.PublicKey{newEd25519Signer(t).PublicKey()},
		Offered:    newEd25519Signer(t).PublicKey(),
	}
	for answer, want := range map[string]bool{
		"yes\n":   true,
		"YES\r\n": true,
		" yes \n": true,
		"y\n":     false,
		"\n":      false,
		"no\n":    false,
		"":        false,
	} {
		var shown bytes.Buffer
		if got := confirmChangedHostKey(strings.NewReader(answer), &shown, change); got != want {
			t.Errorf("answer %q: accepted=%t, want %t", answer, got, want)
		}
		text := shown.String()
		for _, fragment := range []string{
			"server.example.com:22",
			ssh.FingerprintSHA256(change.Remembered[0]),
			ssh.FingerprintSHA256(change.Offered),
			"has not been sent",
		} {
			if !strings.Contains(text, fragment) {
				t.Errorf("the question does not mention %q:\n%s", fragment, text)
			}
		}
	}
}

// testSSHServer accepts connections with the given host keys and counts how
// often a client offered a password.
type testSSHServer struct {
	address   string
	passwords atomic.Int32
}

func startTestSSHServer(t *testing.T, hostKeys ...ssh.Signer) *testSSHServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &testSSHServer{address: listener.Addr().String()}
	config := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			server.passwords.Add(1)
			return nil, nil
		},
	}
	for _, key := range hostKeys {
		config.AddHostKey(key)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				serverConnection, channels, requests, err := ssh.NewServerConn(connection, config)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				go func() {
					for channel := range channels {
						_ = channel.Reject(ssh.Prohibited, "test server")
					}
				}()
				_ = serverConnection.Wait()
			}()
		}
	}()
	return server
}

func dialWith(store *sshHostKeys, address string) (ssh.PublicKey, error) {
	var presented ssh.PublicKey
	config := &ssh.ClientConfig{
		User:    "someone",
		Auth:    buildSSHAuthMethods("the-password"),
		Timeout: 5 * time.Second,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			presented = key
			return store.check(hostname, remote, key)
		},
		HostKeyAlgorithms: store.algorithms(address),
	}
	client, err := ssh.Dial("tcp", address, config)
	if err == nil {
		_ = client.Close()
	}
	return presented, err
}

// A server answering on the right address with another key must not receive
// the stored password.
func TestPasswordIsNotSentToAServerWithAChangedKey(t *testing.T) {
	store := testHostKeys(t, func(hostKeyChange) bool { return false })
	original := startTestSSHServer(t, newEd25519Signer(t))

	if _, err := dialWith(store, original.address); err != nil {
		t.Fatalf("first connection: %v", err)
	}
	if original.passwords.Load() != 1 {
		t.Fatalf("the first connection offered the password %d times, want 1", original.passwords.Load())
	}

	// Same address as far as the launcher is concerned, another key.
	impostor := startTestSSHServer(t, newEd25519Signer(t))
	remembered := store.remembered(original.address)
	if err := store.remember(impostor.address, remembered[0]); err != nil {
		t.Fatal(err)
	}

	_, err := dialWith(store, impostor.address)
	if err == nil {
		t.Fatal("connected to a server with a changed key")
	}
	if !strings.Contains(err.Error(), "has changed") {
		t.Fatalf("unexpected error: %v", err)
	}
	if impostor.passwords.Load() != 0 {
		t.Fatalf("the password was offered %d times to a server with a changed key", impostor.passwords.Load())
	}
}

// A server that holds several keys must keep presenting the one the launcher
// remembered, whatever order the library prefers.
func TestServerWithSeveralKeysPresentsTheRememberedOne(t *testing.T) {
	rsaKey := newRSASigner(t)
	ed25519Key := newEd25519Signer(t)
	server := startTestSSHServer(t, ed25519Key, rsaKey)

	for _, remembered := range []ssh.Signer{rsaKey, ed25519Key} {
		store := testHostKeys(t, func(hostKeyChange) bool { return false })
		if err := store.remember(server.address, remembered.PublicKey()); err != nil {
			t.Fatal(err)
		}
		presented, err := dialWith(store, server.address)
		if err != nil {
			t.Fatalf("remembered %s: %v", remembered.PublicKey().Type(), err)
		}
		if presented == nil || presented.Type() != remembered.PublicKey().Type() {
			t.Fatalf("remembered %s, server presented %v", remembered.PublicKey().Type(), presented)
		}
	}
}
