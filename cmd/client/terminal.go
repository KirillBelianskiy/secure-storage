//go:build darwin || linux

package main

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

type terminal struct{ ctx context.Context }

// Poll so a signal can stop the CLI even while waiting for input.
func (t terminal) Read(b []byte) (int, error) {
	fds := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
	for t.ctx.Err() == nil {
		n, err := unix.Poll(fds, 150)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n > 0 {
			return os.Stdin.Read(b)
		}
	}
	return 0, t.ctx.Err()
}

func hide() (func(), error) {
	fd := int(os.Stdin.Fd())
	old, err := unix.IoctlGetTermios(fd, getAttr)
	if errors.Is(err, unix.ENOTTY) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	next := *old
	next.Lflag &^= unix.ECHO
	if err = unix.IoctlSetTermios(fd, setAttr, &next); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, setAttr, old) }, nil
}
