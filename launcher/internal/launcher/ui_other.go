//go:build !windows && !linux && !darwin

package launcher

func showLauncherMessageBox(message string, title string) {}

// askLauncherYesNo has no dialog to show on this platform; the answer is no.
func askLauncherYesNo(message string, title string) bool { return false }
