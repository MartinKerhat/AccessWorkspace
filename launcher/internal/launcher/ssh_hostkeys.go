package launcher

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"
)

// The launcher's own SSH client (used when the workspace stores the password)
// remembers each server's key the first time it connects and checks it on
// every later connection, so a stored password is never typed into a server
// that merely answers on the right address. The first connection is trusted
// as it is: the launcher has nothing to compare against, and asking the user
// to confirm a fingerprint they cannot check either adds a step without
// adding safety. A changed key stops the connection before the password is
// sent and asks.
//
// The keys live in ssh_known_hosts in the launcher's data directory, in the
// OpenSSH known_hosts format (one "host keytype key" line per server), apart
// from the user's own ~/.ssh/known_hosts, which the system ssh client keeps
// using for connections without a stored password.

const sshKnownHostsFileName = "ssh_known_hosts"

// hostKeyChange describes a server whose key differs from the remembered one.
type hostKeyChange struct {
	Host       string
	Remembered []ssh.PublicKey
	Offered    ssh.PublicKey
}

type sshHostKeys struct {
	path string
	// confirm decides whether a changed key is accepted. nil refuses.
	confirm func(hostKeyChange) bool
}

func newSSHHostKeys(confirm func(hostKeyChange) bool) (*sshHostKeys, error) {
	dir, err := launcherDataDir()
	if err != nil {
		return nil, err
	}
	return &sshHostKeys{path: filepath.Join(dir, sshKnownHostsFileName), confirm: confirm}, nil
}

type knownHostLine struct {
	host string
	key  ssh.PublicKey
}

// hostToken is how a server is named in the file: "host" on port 22,
// "[host]:port" otherwise, lower case.
func hostToken(address string) string {
	return strings.ToLower(knownhosts.Normalize(address))
}

func (s *sshHostKeys) read() []knownHostLine {
	content, err := os.ReadFile(s.path)
	if err != nil {
		return nil
	}
	var lines []knownHostLine
	for _, line := range strings.Split(string(content), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil {
			continue
		}
		key, err := ssh.ParsePublicKey(blob)
		if err != nil || key.Type() != fields[1] {
			continue
		}
		lines = append(lines, knownHostLine{host: strings.ToLower(fields[0]), key: key})
	}
	return lines
}

func (s *sshHostKeys) write(lines []knownHostLine) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	var content strings.Builder
	for _, line := range lines {
		content.WriteString(knownhosts.Line([]string{line.host}, line.key))
		content.WriteString("\n")
	}
	temporary := s.path + ".tmp"
	if err := os.WriteFile(temporary, []byte(content.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, s.path)
}

// remembered returns the keys stored for a server.
func (s *sshHostKeys) remembered(address string) []ssh.PublicKey {
	token := hostToken(address)
	var keys []ssh.PublicKey
	for _, line := range s.read() {
		if line.host == token {
			keys = append(keys, line.key)
		}
	}
	return keys
}

// remember makes key the only key stored for a server.
func (s *sshHostKeys) remember(address string, key ssh.PublicKey) error {
	token := hostToken(address)
	lines := slices.DeleteFunc(s.read(), func(line knownHostLine) bool { return line.host == token })
	return s.write(append(lines, knownHostLine{host: token, key: key}))
}

// plainHostKey is the server's own key: for a host certificate, the key the
// certificate was issued for, which stays the same when the certificate is
// renewed.
func plainHostKey(key ssh.PublicKey) ssh.PublicKey {
	if certificate, ok := key.(*ssh.Certificate); ok {
		return certificate.Key
	}
	return key
}

func sameKey(a ssh.PublicKey, b ssh.PublicKey) bool {
	return a.Type() == b.Type() && string(a.Marshal()) == string(b.Marshal())
}

// check is the ssh.HostKeyCallback. It runs before any authentication, so a
// refusal here means the password never left this computer.
func (s *sshHostKeys) check(address string, _ net.Addr, offered ssh.PublicKey) error {
	offered = plainHostKey(offered)
	known := s.remembered(address)
	if len(known) == 0 {
		if err := s.remember(address, offered); err != nil {
			// Not being able to write the file must not turn into "cannot
			// connect"; the next connection is simply a first one again.
			Logf("ssh: could not remember the key of %s: %v", address, err)
		} else {
			Logf("ssh: remembered the key of %s (%s %s)", address, offered.Type(), ssh.FingerprintSHA256(offered))
		}
		return nil
	}
	for _, key := range known {
		if sameKey(key, offered) {
			return nil
		}
	}

	Logf("ssh: the key of %s changed (offered %s %s)", address, offered.Type(), ssh.FingerprintSHA256(offered))
	if s.confirm == nil || !s.confirm(hostKeyChange{Host: address, Remembered: known, Offered: offered}) {
		return fmt.Errorf("the identity of %s has changed and the new key was not accepted; nothing was sent to the server", address)
	}
	if err := s.remember(address, offered); err != nil {
		Logf("ssh: could not store the new key of %s: %v", address, err)
	} else {
		Logf("ssh: accepted the new key of %s", address)
	}
	return nil
}

// algorithms puts the key types already remembered for a server first, so the
// server is asked for the key the launcher can compare. Without this a
// server holding several keys could present another one after a change of
// preference order (a new launcher version, for example) and look changed.
// nil means "no preference": nothing is remembered yet.
func (s *sshHostKeys) algorithms(address string) []string {
	known := s.remembered(address)
	if len(known) == 0 {
		return nil
	}
	knownTypes := map[string]bool{}
	for _, key := range known {
		knownTypes[key.Type()] = true
	}
	all := append(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys...)
	var preferred, rest []string
	for _, algorithm := range all {
		if knownTypes[hostKeyTypeOf(algorithm)] {
			preferred = append(preferred, algorithm)
		} else {
			rest = append(rest, algorithm)
		}
	}
	return append(preferred, rest...)
}

// hostKeyTypeOf names the key type a host key algorithm proves possession of
// (several signature and certificate algorithms share one key type).
func hostKeyTypeOf(algorithm string) string {
	switch algorithm {
	case ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512,
		ssh.CertAlgoRSAv01, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01:
		return ssh.KeyAlgoRSA
	case ssh.KeyAlgoECDSA256, ssh.CertAlgoECDSA256v01:
		return ssh.KeyAlgoECDSA256
	case ssh.KeyAlgoECDSA384, ssh.CertAlgoECDSA384v01:
		return ssh.KeyAlgoECDSA384
	case ssh.KeyAlgoECDSA521, ssh.CertAlgoECDSA521v01:
		return ssh.KeyAlgoECDSA521
	case ssh.KeyAlgoED25519, ssh.CertAlgoED25519v01:
		return ssh.KeyAlgoED25519
	}
	return strings.TrimSuffix(algorithm, "-cert-v01@openssh.com")
}

// applySSHHostKeyCheck sets host key verification on a client configuration
// for the server at address ("host:port").
func applySSHHostKeyCheck(config *ssh.ClientConfig, address string) {
	hostKeys, err := newSSHHostKeys(askAboutChangedHostKey)
	if err != nil {
		// No data directory means nothing can be remembered or compared.
		Logf("ssh: host keys are not checked: %v", err)
		config.HostKeyCallback = ssh.InsecureIgnoreHostKey()
		return
	}
	config.HostKeyCallback = hostKeys.check
	config.HostKeyAlgorithms = hostKeys.algorithms(address)
}

// askAboutChangedHostKey asks in the session's own terminal, which is where
// the user is looking when the connection starts.
func askAboutChangedHostKey(change hostKeyChange) bool {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return false
	}
	return confirmChangedHostKey(os.Stdin, os.Stdout, change)
}

func confirmChangedHostKey(input io.Reader, output io.Writer, change hostKeyChange) bool {
	fmt.Fprintf(output, "\r\nThe identity of %s has changed since the last connection.\r\n\r\n", change.Host)
	for _, key := range change.Remembered {
		fmt.Fprintf(output, "  Remembered:  %s %s\r\n", key.Type(), ssh.FingerprintSHA256(key))
	}
	fmt.Fprintf(output, "  Offered now: %s %s\r\n\r\n", change.Offered.Type(), ssh.FingerprintSHA256(change.Offered))
	fmt.Fprint(output, "This is expected after the server was reinstalled or its keys were replaced.\r\n")
	fmt.Fprint(output, "It also happens when something between you and the server is intercepting\r\n")
	fmt.Fprint(output, "the connection. The stored password has not been sent.\r\n\r\n")
	fmt.Fprint(output, `Type "yes" to trust the new key and connect, anything else to cancel: `)

	answer, _ := bufio.NewReader(input).ReadString('\n')
	fmt.Fprint(output, "\r\n")
	return strings.EqualFold(strings.TrimSpace(answer), "yes")
}
