package main

import (
	"os"
	"strings"
	"syscall"
)

// lockDB keeps a second control plane off the database until this process ends.
func lockDB(db string) (unlock func(), err error) {
	if db == ":memory:" || strings.HasPrefix(db, "file:") {
		return func() {}, nil
	}
	f, err := os.OpenFile(db+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
