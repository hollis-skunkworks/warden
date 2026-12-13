//go:build unix

package client

import (
	"context"
	"errors"
	"os"
	"syscall"
	"time"
)

// lockFile takes an exclusive advisory lock on path (created 0600), so two processes sharing a parent file
// cannot both present the same parent (which Warden would treat as reuse and revoke the family).
//
// It waits for the lock until ctx ends, then gives up with ctx's error. A blocking flock cannot be
// interrupted (SIGTERM left `warden token` stuck in it until kill -9), so it polls a non-blocking flock,
// backing off from 5ms to 100ms between tries.
func lockFile(ctx context.Context, path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // G304: the configured parent file's lock
	if err != nil {
		return nil, err
	}
	fd := int(f.Fd()) //nolint:gosec // G115: fd fits in int
	delay := 5 * time.Millisecond
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(fd, syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, err
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			_ = f.Close()
			return nil, ctx.Err()
		case <-t.C:
		}
		delay = min(delay*2, 100*time.Millisecond)
	}
}
