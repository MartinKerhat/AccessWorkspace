//go:build windows

package launcher

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestCredentialBlobIsUTF16WithoutTerminator(t *testing.T) {
	// The bytes cmdkey.exe stores for the same password.
	want := []byte{0x44, 0, 0x75, 0, 0x6D, 0, 0x6D, 0, 0x79, 0, 0x2D, 0, 0x50, 0, 0x77, 0, 0x31, 0}
	if got := credentialBlob("Dummy-Pw1"); !bytes.Equal(got, want) {
		t.Fatalf("got % X, want % X", got, want)
	}
	if got := credentialBlob(""); len(got) != 0 {
		t.Fatalf("an empty password must give an empty blob, got % X", got)
	}
	// Outside the basic plane: one character, two UTF-16 units.
	if got := credentialBlob("ž😀"); !bytes.Equal(got, []byte{0x7E, 0x01, 0x3D, 0xD8, 0x00, 0xDE}) {
		t.Fatalf("got % X", got)
	}
}

func TestCredentialStructMatchesWindows(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout checked for 64-bit Windows, the only build that is released")
	}
	var credential winCredential
	for name, check := range map[string][2]uintptr{
		"size":           {unsafe.Sizeof(credential), 80},
		"TargetName":     {unsafe.Offsetof(credential.TargetName), 8},
		"LastWritten":    {unsafe.Offsetof(credential.LastWritten), 24},
		"CredentialBlob": {unsafe.Offsetof(credential.CredentialBlob), 40},
		"Persist":        {unsafe.Offsetof(credential.Persist), 48},
		"Attributes":     {unsafe.Offsetof(credential.Attributes), 56},
		"UserName":       {unsafe.Offsetof(credential.UserName), 72},
	} {
		if check[0] != check[1] {
			t.Errorf("%s is at %d, Windows expects %d", name, check[0], check[1])
		}
	}
}

// The tests below write to the Credential Manager of the account that runs
// them: entries for made-up ".invalid" names with a made-up password, removed
// again before the test ends. They run only when asked for:
//
//	$env:LAUNCHER_TEST_CREDENTIAL_MANAGER = "1"; go test ./internal/launcher/ -run Credential
func credentialManagerTest(t *testing.T) string {
	t.Helper()
	if os.Getenv("LAUNCHER_TEST_CREDENTIAL_MANAGER") != "1" {
		t.Skip("set LAUNCHER_TEST_CREDENTIAL_MANAGER=1 to run against the real Credential Manager")
	}
	random := make([]byte, 6)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	return "aw-launcher-test-" + hex.EncodeToString(random) + ".invalid"
}

type readCredential struct {
	Type    uint32
	Persist uint32
	Flags   uint32
	User    string
	Blob    []byte
}

func readWindowsCredential(target string, credentialType uint32) (*readCredential, error) {
	procCredReadW := advapi32.NewProc("CredReadW")
	procCredFree := advapi32.NewProc("CredFree")
	targetPointer, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	var pointer *winCredential
	result, _, callErr := procCredReadW.Call(uintptr(unsafe.Pointer(targetPointer)), uintptr(credentialType), 0, uintptr(unsafe.Pointer(&pointer)))
	if result == 0 {
		return nil, callErr
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(pointer)))
	read := &readCredential{
		Type:    pointer.Type,
		Persist: pointer.Persist,
		Flags:   pointer.Flags,
		User:    windows.UTF16PtrToString(pointer.UserName),
	}
	if pointer.CredentialBlobSize > 0 {
		read.Blob = bytes.Clone(unsafe.Slice(pointer.CredentialBlob, pointer.CredentialBlobSize))
	}
	return read, nil
}

func TestCredentialRoundTrip(t *testing.T) {
	name := credentialManagerTest(t)
	entries := []storedCredential{
		{Target: "TERMSRV/" + name, Type: credTypeGeneric},
		{Target: name, Type: credTypeDomainPassword},
	}
	t.Cleanup(func() { clearWindowsCredentials(entries) })

	for _, entry := range entries {
		if err := writeWindowsCredential(entry.Type, entry.Target, `EXAMPLE\someone`, "Dummy-Pw1"); err != nil {
			t.Fatalf("write %s: %v", entry.Target, err)
		}
		read, err := readWindowsCredential(entry.Target, entry.Type)
		if err != nil {
			t.Fatalf("read %s back: %v", entry.Target, err)
		}
		// What cmdkey.exe writes for the same request.
		if read.Type != entry.Type || read.Persist != credPersistEnterprise || read.Flags != 0 || read.User != `EXAMPLE\someone` {
			t.Errorf("%s: stored as %+v", entry.Target, read)
		}
		// Windows returns the password of a generic entry only.
		if entry.Type == credTypeGeneric && !bytes.Equal(read.Blob, credentialBlob("Dummy-Pw1")) {
			t.Errorf("%s: stored password bytes % X", entry.Target, read.Blob)
		}
	}

	clearWindowsCredentials(entries)
	for _, entry := range entries {
		if _, err := readWindowsCredential(entry.Target, entry.Type); err != windows.ERROR_NOT_FOUND {
			t.Errorf("%s is still there after removal (read error: %v)", entry.Target, err)
		}
	}
	// Removing what is already gone is not an error worth reporting.
	clearWindowsCredentials(entries)
}

// The entries must go when the remote desktop client exits, and a launcher
// started for one connection must wait for that.
func TestCredentialsAreRemovedWhenTheClientExits(t *testing.T) {
	name := credentialManagerTest(t)
	entries := []storedCredential{{Target: "TERMSRV/" + name, Type: credTypeGeneric}}
	t.Cleanup(func() { clearWindowsCredentials(entries) })
	if err := writeWindowsCredential(credTypeGeneric, entries[0].Target, "someone", "Dummy-Pw1"); err != nil {
		t.Fatal(err)
	}

	// Stands in for mstsc: a process that lives for about two seconds.
	client := exec.Command("ping.exe", "-n", "3", "127.0.0.1")
	hideWindow(client)
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	clearRDPCredentialsWhenDone(entries, client.Process.Pid)

	if _, err := readWindowsCredential(entries[0].Target, credTypeGeneric); err != nil {
		t.Fatalf("the entry must stay while the client runs: %v", err)
	}
	started := time.Now()
	finished := make(chan struct{})
	go func() {
		_ = client.Wait()
		WaitForBackgroundWork()
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(30 * time.Second):
		t.Fatal("the cleanup did not finish after the client exited")
	}
	if waited := time.Since(started); waited < time.Second {
		t.Fatalf("the cleanup did not wait for the client (%s)", waited)
	}
	if _, err := readWindowsCredential(entries[0].Target, credTypeGeneric); err != windows.ERROR_NOT_FOUND {
		t.Fatalf("the entry is still there after the client exited (read error: %v)", err)
	}
}
