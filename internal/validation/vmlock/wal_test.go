package vmlock

import (
	"context"
	"strings"
	"testing"
	"time"
)

func walFixture(t *testing.T, kind, state string) WAL {
	t.Helper()
	started := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	first, err := Prepare(context.Background(), backend(), "vm-101", "run-a", "validation", started)
	if err != nil {
		t.Fatal(err)
	}
	leasing := []Lease{first}
	if kind == "preflight" {
		first.Record.Actor, first.Record.RunID = "preflight-a", "run-a"
		first.OwnedAnnotation = first.OriginalAnnotation + Delimiter + mustRecord(first.Record)
		second := first
		second.Record.Actor, second.Record.RunID = "preflight-b", "run-b"
		second.OwnedAnnotation = second.OriginalAnnotation + Delimiter + mustRecord(second.Record)
		leasing = []Lease{first, second}
	}
	wal := NewWAL(kind, "0123456789abcdef0123456789abcdef", "run", started.Format("20060102T150405Z"), started.Add(time.Minute).Format("20060102T150405Z"), leasing...)
	wal.State = state
	winner := "owner"
	if kind == "preflight" {
		winner = "preflight-a"
	}
	switch state {
	case WALAcquired:
		wal.Winner, wal.AcquiredChangeVersion = winner, "2"
	case WALFailed:
		wal.Failure = "CAS contention"
	case WALUncertain:
		wal.Failure = "CAS outcome unknown"
	case WALResolved:
		wal.Winner, wal.AcquiredChangeVersion, wal.RestoredChangeVersion = winner, "2", "3"
	}
	return wal
}

func TestWALAcceptsExactKindStateMatrix(t *testing.T) {
	for _, kind := range []string{"acquire", "preflight"} {
		for _, state := range []string{WALIntent, WALAcquired, WALFailed, WALUncertain, WALResolved} {
			t.Run(kind+"-"+state, func(t *testing.T) {
				if err := validateWAL(walFixture(t, kind, state)); err != nil {
					t.Fatal(err)
				}
			})
		}
		wal := walFixture(t, kind, WALUncertain)
		wal.Winner, wal.AcquiredChangeVersion = "owner", "2"
		if kind == "preflight" {
			wal.Winner = "preflight-b"
		}
		if err := validateWAL(wal); err != nil {
			t.Fatalf("owned uncertain %s: %v", kind, err)
		}
	}
}

func TestWALRejectsImpossibleKindStateCombinations(t *testing.T) {
	tests := []struct {
		name   string
		kind   string
		state  string
		mutate func(*WAL)
	}{
		{"unknown-kind", "acquire", WALIntent, func(w *WAL) { w.Kind = "other" }},
		{"acquire-extra-intent", "acquire", WALIntent, func(w *WAL) { w.IntendedAnnotations = append(w.IntendedAnnotations, w.IntendedAnnotations[0]) }},
		{"preflight-missing-intent", "preflight", WALIntent, func(w *WAL) { w.IntendedAnnotations = w.IntendedAnnotations[:1] }},
		{"acquire-wrong-name", "acquire", WALIntent, func(w *WAL) { w.IntendedAnnotations[0].Name = "preflight-a" }},
		{"preflight-wrong-order", "preflight", WALIntent, func(w *WAL) {
			w.IntendedAnnotations[0], w.IntendedAnnotations[1] = w.IntendedAnnotations[1], w.IntendedAnnotations[0]
		}},
		{"preflight-duplicate-name", "preflight", WALIntent, func(w *WAL) { w.IntendedAnnotations[1].Name = "preflight-a" }},
		{"intent-winner", "acquire", WALIntent, func(w *WAL) { w.Winner = "owner" }},
		{"intent-acquired", "acquire", WALIntent, func(w *WAL) { w.AcquiredChangeVersion = "2" }},
		{"intent-restored", "acquire", WALIntent, func(w *WAL) { w.RestoredChangeVersion = "3" }},
		{"intent-failure", "acquire", WALIntent, func(w *WAL) { w.Failure = "failure" }},
		{"acquired-wrong-winner", "acquire", WALAcquired, func(w *WAL) { w.Winner = "preflight-a" }},
		{"acquired-missing-version", "acquire", WALAcquired, func(w *WAL) { w.AcquiredChangeVersion = "" }},
		{"acquired-original-version", "acquire", WALAcquired, func(w *WAL) { w.AcquiredChangeVersion = w.OriginalChangeVersion }},
		{"acquired-restored", "acquire", WALAcquired, func(w *WAL) { w.RestoredChangeVersion = "3" }},
		{"acquired-failure", "acquire", WALAcquired, func(w *WAL) { w.Failure = "failure" }},
		{"failed-missing-failure", "acquire", WALFailed, func(w *WAL) { w.Failure = "" }},
		{"failed-oversize-failure", "acquire", WALFailed, func(w *WAL) { w.Failure = strings.Repeat("x", MaxWALFailureBytes+1) }},
		{"failed-winner", "acquire", WALFailed, func(w *WAL) { w.Winner = "owner" }},
		{"failed-acquired", "acquire", WALFailed, func(w *WAL) { w.AcquiredChangeVersion = "2" }},
		{"failed-restored", "acquire", WALFailed, func(w *WAL) { w.RestoredChangeVersion = "3" }},
		{"uncertain-missing-failure", "acquire", WALUncertain, func(w *WAL) { w.Failure = "" }},
		{"uncertain-winner-only", "acquire", WALUncertain, func(w *WAL) { w.Winner = "owner" }},
		{"uncertain-version-only", "acquire", WALUncertain, func(w *WAL) { w.AcquiredChangeVersion = "2" }},
		{"uncertain-wrong-winner", "acquire", WALUncertain, func(w *WAL) { w.Winner, w.AcquiredChangeVersion = "preflight-a", "2" }},
		{"uncertain-original-version", "acquire", WALUncertain, func(w *WAL) { w.Winner, w.AcquiredChangeVersion = "owner", w.OriginalChangeVersion }},
		{"uncertain-restored", "acquire", WALUncertain, func(w *WAL) { w.RestoredChangeVersion = "3" }},
		{"resolved-wrong-winner", "preflight", WALResolved, func(w *WAL) { w.Winner = "owner" }},
		{"resolved-missing-acquired", "acquire", WALResolved, func(w *WAL) { w.AcquiredChangeVersion = "" }},
		{"resolved-original-acquired", "acquire", WALResolved, func(w *WAL) { w.AcquiredChangeVersion = w.OriginalChangeVersion }},
		{"resolved-missing-restored", "acquire", WALResolved, func(w *WAL) { w.RestoredChangeVersion = "" }},
		{"resolved-original-restored", "acquire", WALResolved, func(w *WAL) { w.RestoredChangeVersion = w.OriginalChangeVersion }},
		{"resolved-winner-restored", "acquire", WALResolved, func(w *WAL) { w.RestoredChangeVersion = w.AcquiredChangeVersion }},
		{"resolved-failure", "acquire", WALResolved, func(w *WAL) { w.Failure = "failure" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			wal := walFixture(t, test.kind, test.state)
			test.mutate(&wal)
			if err := validateWAL(wal); err == nil {
				t.Fatal("invalid WAL was accepted")
			}
		})
	}
}
