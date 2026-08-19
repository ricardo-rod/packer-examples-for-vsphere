package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteNewRejectsTargetRaceAndHardlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "evidence.json")
	_, err := WriteNewWithHooks(target, []byte("safe\n"), Hooks{BeforeRename: func() {
		_ = os.WriteFile(target, []byte("racer\n"), 0o600)
	}})
	if err == nil {
		t.Fatal("raced target was replaced")
	}
	payload, _ := os.ReadFile(target)
	if string(payload) != "racer\n" {
		t.Fatalf("target = %q", payload)
	}
	os.Remove(target)
	original := filepath.Join(directory, "original")
	if err := os.WriteFile(original, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(original, target); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(target, []byte("unsafe")); err == nil {
		t.Fatal("hardlinked target was replaced")
	}
}

func TestWriteNewUsesOpenedParentAfterPathReplacement(t *testing.T) {
	root := t.TempDir()
	parent := filepath.Join(root, "parent")
	outside := filepath.Join(root, "outside")
	os.Mkdir(parent, 0o700)
	os.Mkdir(outside, 0o700)
	target := filepath.Join(parent, "evidence.json")
	_, err := WriteNewWithHooks(target, []byte("safe\n"), Hooks{BeforeRename: func() {
		_ = os.Rename(parent, filepath.Join(root, "original-parent"))
		_ = os.Symlink(outside, parent)
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "evidence.json")); !os.IsNotExist(err) {
		t.Fatal("writer followed replacement symlink")
	}
	payload, err := os.ReadFile(filepath.Join(root, "original-parent", "evidence.json"))
	if err != nil || string(payload) != "safe\n" {
		t.Fatalf("payload=%q err=%v", payload, err)
	}
}

func TestWriteNewReportsCommittedDurabilityUncertain(t *testing.T) {
	target := filepath.Join(t.TempDir(), "evidence.json")
	result, err := WriteNewWithHooks(target, []byte("committed\n"), Hooks{SyncDirectory: func(int) error { return syscall.EIO }})
	var uncertain *CommitUncertainError
	if !result.Committed || !errors.As(err, &uncertain) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if payload, readErr := os.ReadFile(target); readErr != nil || string(payload) != "committed\n" {
		t.Fatalf("payload=%q err=%v", payload, readErr)
	}
}

func TestReplaceRequiresSafeExistingFileAndPublishesAtomically(t *testing.T) {
	target := filepath.Join(t.TempDir(), "wal.json")
	if err := os.WriteFile(target, []byte("intent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := Replace(target, []byte("resolved\n"))
	if err != nil || !result.Committed {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	payload, err := os.ReadFile(target)
	if err != nil || string(payload) != "resolved\n" {
		t.Fatalf("payload=%q err=%v", payload, err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Replace(target, []byte("unsafe\n")); err == nil {
		t.Fatal("unsafe WAL target was replaced")
	}
}
