//go:build linux

package launcher

import "os/exec"

// showLauncherMessageBox surfaces a launch failure to the user. Best effort:
// zenity (GTK dialog) if present, then a desktop notification; the log
// remains the source of truth either way.
func showLauncherMessageBox(message string, title string) {
	if path, err := exec.LookPath("zenity"); err == nil {
		if err := exec.Command(path, "--error", "--title", title, "--text", message).Start(); err == nil {
			return
		}
	}
	if path, err := exec.LookPath("notify-send"); err == nil {
		_ = exec.Command(path, "--urgency=critical", title, message).Start()
	}
}

// askLauncherYesNo asks a question through zenity or kdialog and reports
// whether the user chose Yes. Without either tool there is no way to ask, and
// the answer is no.
func askLauncherYesNo(message string, title string) bool {
	if path, err := exec.LookPath("zenity"); err == nil {
		return exec.Command(path, "--question", "--title", title, "--text", message).Run() == nil
	}
	if path, err := exec.LookPath("kdialog"); err == nil {
		return exec.Command(path, "--title", title, "--yesno", message).Run() == nil
	}
	Logf("cannot ask %q: neither zenity nor kdialog is installed", title)
	return false
}
