//go:build !windows

package main

import (
	"os/exec"
)

func hideWindow(*exec.Cmd) {}

// openWindow opens the dashboard in the desktop's default browser.
func openWindow(url string) {
	if err := exec.Command("xdg-open", url).Start(); err != nil {
		println("open", url)
	}
}

func messageBox(_, _ string) {}
