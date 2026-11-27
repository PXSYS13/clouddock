package main

import (
	"fmt"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
)

// openBrowser launches the system default browser for an http/https URL.
// The URL is always passed directly as an argv element without invoking a shell.
func openBrowser(rawURL string) error {
	target := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(target)
	if err != nil {
		return fmt.Errorf("parse browser url: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("refusing to open non-http(s) url %q", target)
	}

	name, args := browserCommand(runtime.GOOS, parsed.String())
	// #nosec G204 -- fixed OS browser launcher with validated http/https local URL
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", name, err)
	}

	// Reap the launcher child process asynchronously so it does not linger as a zombie.
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

func browserCommand(goos, targetURL string) (string, []string) {
	switch goos {
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", targetURL}
	case "darwin":
		return "open", []string{targetURL}
	default:
		return "xdg-open", []string{targetURL}
	}
}
