//go:build unix

package main

import "syscall"

// execProcess replaces this process with path (execve).
func execProcess(path string, args, env []string) error { return syscall.Exec(path, args, env) } //nolint:gosec // G204: the operator's own command line
