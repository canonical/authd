// Package sshservice identifies the PAM service used by sshd.
package sshservice

import "strings"

// ServiceName is the PAM service name used by sshd. Override it at build time
// with -ldflags "-X github.com/canonical/authd/internal/sshservice.ServiceName=...".
var ServiceName = "sshd"

// Normalize converts a PAM service name the way PAM does: lowercase and keep
// only the component after the last slash.
func Normalize(name string) string {
	name = strings.ToLower(name)
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	return name
}

// IsSSH reports whether the PAM service name exactly matches the configured SSH service.
func IsSSH(name string) bool {
	name = Normalize(name)
	return name != "" && name == Normalize(ServiceName)
}
