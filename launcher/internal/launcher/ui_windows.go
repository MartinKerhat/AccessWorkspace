//go:build windows

package launcher

import (
	"syscall"
	"unsafe"
)

func showLauncherMessageBox(message string, title string) {
	user32 := syscall.NewLazyDLL("user32.dll")
	messageBoxW := user32.NewProc("MessageBoxW")
	messagePtr, _ := syscall.UTF16PtrFromString(message)
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	messageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(messagePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		0,
	)
}

// askLauncherYesNo shows a question on top of other windows and reports
// whether the user chose Yes. No is the default button.
func askLauncherYesNo(message string, title string) bool {
	const (
		mbYesNo         = 0x00000004
		mbIconWarning   = 0x00000030
		mbDefButton2    = 0x00000100
		mbSetForeground = 0x00010000
		mbTopMost       = 0x00040000
		idYes           = 6
	)
	user32 := syscall.NewLazyDLL("user32.dll")
	messageBoxW := user32.NewProc("MessageBoxW")
	messagePtr, _ := syscall.UTF16PtrFromString(message)
	titlePtr, _ := syscall.UTF16PtrFromString(title)
	result, _, _ := messageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(messagePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		mbYesNo|mbIconWarning|mbDefButton2|mbSetForeground|mbTopMost,
	)
	return result == idYes
}
