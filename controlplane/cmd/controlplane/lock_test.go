package main

import (
	"path/filepath"
	"testing"
)

func TestOnlyOneControlPlaneHoldsADatabase(t *testing.T) {
	db := filepath.Join(t.TempDir(), "sandbox.db")
	unlock, err := lockDB(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockDB(db); err == nil {
		t.Fatal("a second lock was granted")
	}
	unlock()
	again, err := lockDB(db)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	again()
}
