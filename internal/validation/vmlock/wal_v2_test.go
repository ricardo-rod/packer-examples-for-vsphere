package vmlock

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func configWALFixture(t *testing.T, state string) ConfigWALV2 {
	t.Helper()
	identity, started, operationID := configInputs()
	leases, err := PrepareConfigPreflightV2(context.Background(), newConfigBackend(), identity, operationID, "run", "probe", started)
	if err != nil {
		t.Fatal(err)
	}
	wal := NewConfigWALV2(operationID, "run", "original", started.Format("20060102T150405Z"), started.Add(45*time.Second).Format("20060102T150405Z"), leases)
	wal.State = state
	switch state {
	case WALAcquired:
		wal.Winner, wal.AcquiredChangeVersion = "preflight-a", "2"
	case WALFailed:
		wal.Failure = "definitive failure"
	case WALUncertain:
		wal.Failure = "unknown outcome"
	case WALResolved:
		wal.Winner, wal.AcquiredChangeVersion, wal.RestoredChangeVersion = "preflight-a", "2", "3"
	}
	return wal
}

func TestConfigWALV2StateMatrixAndBounds(t *testing.T) {
	for _, state := range []string{WALIntent, WALAcquired, WALFailed, WALUncertain, WALResolved} {
		if err := validateConfigWALV2(configWALFixture(t, state)); err != nil {
			t.Fatalf("%s: %v", state, err)
		}
	}
	wal := configWALFixture(t, WALUncertain)
	wal.Failure = strings.Repeat("x", MaxWALFailureBytes+1)
	if validateConfigWALV2(wal) == nil {
		t.Fatal("oversize failure accepted")
	}
	wal = configWALFixture(t, WALIntent)
	wal.Intents[0].ValueSHA256 = strings.Repeat("0", 64)
	if validateConfigWALV2(wal) == nil {
		t.Fatal("invalid value hash accepted")
	}
}

func TestWALLoadersStrictlyDiscriminateSchemas(t *testing.T) {
	directory := t.TempDir()
	v2Path := filepath.Join(directory, "v2.json")
	if err := (FileConfigWALV2{Path: v2Path}).CreateV2(configWALFixture(t, WALIntent)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWAL(v2Path); err == nil {
		t.Fatal("v1 loader accepted v2")
	}
	v1Path := filepath.Join(directory, "v1.json")
	if err := writeWAL(v1Path, walFixture(t, "acquire", WALIntent), true); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfigWALV2(v1Path); err == nil {
		t.Fatal("v2 loader accepted v1")
	}
	if _, err := LoadWAL(v1Path); err != nil {
		t.Fatalf("v1 fixture no longer readable: %v", err)
	}
}

func TestConfigWALV2RejectsUnknownSchemaAndKind(t *testing.T) {
	for _, mutate := range []func(*ConfigWALV2){func(w *ConfigWALV2) { w.SchemaVersion = 3 }, func(w *ConfigWALV2) { w.Kind = "other" }, func(w *ConfigWALV2) { w.Primitive = "other" }} {
		wal := configWALFixture(t, WALIntent)
		mutate(&wal)
		if validateConfigWALV2(wal) == nil {
			t.Fatal("unknown discriminator accepted")
		}
	}
}

func TestConfigWALV2RejectsIntentIdentityAndOperationMismatch(t *testing.T) {
	for _, mutate := range []func(*ConfigWALV2){
		func(w *ConfigWALV2) { w.Candidate.Moref = "vm-999" },
		func(w *ConfigWALV2) { w.OperationID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
		func(w *ConfigWALV2) { w.Intents[1] = w.Intents[0]; w.Intents[1].Name = "preflight-b" },
	} {
		wal := configWALFixture(t, WALIntent)
		mutate(&wal)
		if validateConfigWALV2(wal) == nil {
			t.Fatal("unbound config WAL intent accepted")
		}
	}
}

func TestConfigWALV2PublishedMode0600(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wal.json")
	store := FileConfigWALV2{Path: path}
	if err := store.CreateV2(configWALFixture(t, WALIntent)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", info.Mode().Perm(), err)
	}
	if _, err := store.LoadV2(); err != nil {
		t.Fatal(err)
	}
}
