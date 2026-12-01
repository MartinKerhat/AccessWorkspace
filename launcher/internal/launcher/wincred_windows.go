//go:build windows

package launcher

import (
	"fmt"
	"runtime"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The RDP hand-off puts the connection's password into Windows Credential
// Manager, where mstsc looks for it. The entries are written through the
// credential API. They used to be written by running cmdkey.exe with the
// password as an argument, which shows the password to everything that can
// read process command lines: other programs of the same user, process
// creation auditing, endpoint monitoring.
//
// The fields are the ones cmdkey writes (checked against its output): no
// flags, no attributes, enterprise persistence, and the password as UTF-16
// without a terminator.

const (
	credTypeGeneric        = 1 // cmdkey /generic:
	credTypeDomainPassword = 2 // cmdkey /add:
	credPersistEnterprise  = 3
)

// winCredential is CREDENTIALW.
type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	advapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
)

// storedCredential names an entry this launcher wrote and has to remove.
type storedCredential struct {
	Target string
	Type   uint32
}

// credentialBlob encodes a password the way Credential Manager stores it:
// UTF-16, little endian, no terminator.
func credentialBlob(password string) []byte {
	units := utf16.Encode([]rune(password))
	blob := make([]byte, 0, len(units)*2)
	for _, unit := range units {
		blob = append(blob, byte(unit), byte(unit>>8))
	}
	return blob
}

func writeWindowsCredential(credentialType uint32, target string, user string, password string) error {
	targetPointer, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("credential target: %w", err)
	}
	userPointer, err := windows.UTF16PtrFromString(user)
	if err != nil {
		return fmt.Errorf("credential user name: %w", err)
	}
	blob := credentialBlob(password)
	defer func() {
		for index := range blob {
			blob[index] = 0
		}
	}()

	credential := winCredential{
		Type:               credentialType,
		TargetName:         targetPointer,
		CredentialBlobSize: uint32(len(blob)),
		Persist:            credPersistEnterprise,
		UserName:           userPointer,
	}
	if len(blob) > 0 {
		credential.CredentialBlob = &blob[0]
	}
	result, _, callErr := procCredWriteW.Call(uintptr(unsafe.Pointer(&credential)), 0)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(targetPointer)
	runtime.KeepAlive(userPointer)
	if result == 0 {
		return fmt.Errorf("write to Credential Manager: %w", callErr)
	}
	return nil
}

func deleteWindowsCredential(entry storedCredential) error {
	targetPointer, err := windows.UTF16PtrFromString(entry.Target)
	if err != nil {
		return err
	}
	result, _, callErr := procCredDeleteW.Call(uintptr(unsafe.Pointer(targetPointer)), uintptr(entry.Type), 0)
	runtime.KeepAlive(targetPointer)
	if result == 0 {
		return callErr
	}
	return nil
}

func clearWindowsCredentials(entries []storedCredential) {
	for _, entry := range entries {
		if err := deleteWindowsCredential(entry); err != nil && err != windows.ERROR_NOT_FOUND {
			Logf("rdp: could not remove the stored credential for %s: %v", entry.Target, err)
		}
	}
}

// rdpCredentialLifetime is how long the entries stay when the session
// outlives it. mstsc reads them while connecting; they are not needed after.
const rdpCredentialLifetime = 10 * time.Minute

// clearRDPCredentialsWhenDone removes the entries when the remote desktop
// client (process id pid) exits, or after rdpCredentialLifetime, whichever
// comes first. It counts as background work, so a launcher process started
// for this one connection (by an access-workspace:// link) stays until the
// entries are gone instead of leaving them behind for good.
func clearRDPCredentialsWhenDone(entries []storedCredential, pid int) {
	if len(entries) == 0 {
		return
	}
	// Opened here, while the caller still holds the process: the id cannot
	// have been reused for another process yet.
	process, openErr := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	backgroundWork.Add(1)
	go func() {
		defer backgroundWork.Done()
		if openErr == nil {
			_, _ = windows.WaitForSingleObject(process, uint32(rdpCredentialLifetime/time.Millisecond))
			_ = windows.CloseHandle(process)
		} else {
			time.Sleep(rdpCredentialLifetime)
		}
		clearWindowsCredentials(entries)
		Logf("rdp: removed the stored credentials (%d entries)", len(entries))
	}()
}
