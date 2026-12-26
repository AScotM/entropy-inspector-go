// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"os"
	"syscall"
)

func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	// Stat first so ordinary FIFOs, sockets, directories and devices are
	// rejected without opening them. O_NONBLOCK protects the FIFO race.
	before, err := os.Stat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("not a regular file: %q", path)
	}

	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %q: %w", path, err)
	}
	actual, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("stat open file %q: %w", path, err)
	}
	if !actual.Mode().IsRegular() || !sameSnapshot(before, actual) {
		f.Close()
		return nil, nil, fmt.Errorf("file changed while opening: %q", path)
	}
	return f, actual, nil
}

func sameSnapshot(before, after os.FileInfo) bool {
	if !os.SameFile(before, after) ||
		before.Size() != after.Size() ||
		before.Mode() != after.Mode() ||
		!before.ModTime().Equal(after.ModTime()) {
		return false
	}
	// Linux ctime catches metadata changes and many same-size rewrites even
	// when mtime is restored. Atime is deliberately ignored (reads can alter it).
	a, aOK := before.Sys().(*syscall.Stat_t)
	b, bOK := after.Sys().(*syscall.Stat_t)
	return aOK && bOK && a.Ctim == b.Ctim
}

func verifyFileStable(f *os.File, path string, before os.FileInfo) error {
	after, err := f.Stat()
	if err != nil {
		return fmt.Errorf("final file stat %q: %w", path, err)
	}
	current, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("final path stat %q: %w", path, err)
	}
	if !sameSnapshot(before, after) || !sameSnapshot(before, current) {
		return fmt.Errorf("file or path changed during analysis: %q", path)
	}
	return nil
}
