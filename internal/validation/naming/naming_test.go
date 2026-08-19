package naming

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, value string
		wantError   bool
	}{
		{"RHEL 10.2 candidate", "linux-rhel-10.2-candidate-20260809T120000Z-run-1", false},
		{"maximum run ID", "linux-rhel-10.2-candidate-20260809T120000Z-" + strings.Repeat("a", 64), false},
		{"legacy RHEL 10.1 candidate", "linux-rhel-10.1-candidate-20260809T120000Z-run-1", true},
		{"other family", "linux-ubuntu-24.04-candidate-20260809T120000Z-run-1", true},
		{"unsafe suffix", "linux-rhel-10.2-candidate-20260809T120000Z-run/1", true},
		{"invalid timestamp", "linux-rhel-10.2-candidate-20261309T120000Z-run-1", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate, err := Parse(test.value)
			if (err != nil) != test.wantError {
				t.Fatalf("Parse() error = %v", err)
			}
			if err == nil && (candidate.Base != "linux-rhel-10.2" || candidate.Golden != "linux-rhel-10.2-golden") {
				t.Fatalf("base = %q, golden = %q", candidate.Base, candidate.Golden)
			}
		})
	}
}

func TestCloneProductionCandidate(t *testing.T) {
	candidate, err := Parse("linux-rhel-10.2-candidate-20260819T011132Z-a5857edd1c8c88ba537137b76ed9d291")
	if err != nil {
		t.Fatal(err)
	}
	started := time.Date(2026, 8, 19, 2, 31, 32, 0, time.UTC)
	clone, hostname, err := Clone(candidate, started, "EC731C90")
	if err != nil {
		t.Fatal(err)
	}
	const expected = "r102-v-260ce9b9a71238940277df2fd22ab3a7473255c3-20260819t023132z-ec731c90"
	if clone != expected || len(clone) != 73 {
		t.Fatalf("clone = %q (%d bytes)", clone, len(clone))
	}
	control, controlHostname, err := Control(clone, hostname)
	if err != nil {
		t.Fatal(err)
	}
	if control != expected+"c" || len(control) != 74 || controlHostname != hostname+"c" {
		t.Fatalf("control = %q (%d bytes), hostname = %q", control, len(control), controlHostname)
	}
}

func TestCloneMaximumInputsReach79ByteControl(t *testing.T) {
	candidate, err := Parse("linux-rhel-10.2-candidate-20260809T120000Z-" + strings.Repeat("f", 64))
	if err != nil {
		t.Fatal(err)
	}
	clone, hostname, err := Clone(candidate, time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), strings.Repeat("a", maxNonceBytes))
	if err != nil {
		t.Fatal(err)
	}
	control, controlHostname, err := Control(clone, hostname)
	if err != nil {
		t.Fatal(err)
	}
	if len(clone) != 78 || len(control) != 79 || control != clone+"c" {
		t.Fatalf("validation/control lengths = %d/%d", len(clone), len(control))
	}
	if len(hostname) > 62 || len(controlHostname) > 63 {
		t.Fatalf("hostname lengths = %d/%d", len(hostname), len(controlHostname))
	}
}

func TestCloneIsDeterministicAndCandidateBound(t *testing.T) {
	started := time.Date(2026, 8, 9, 13, 0, 0, 0, time.UTC)
	first, _ := Parse("linux-rhel-10.2-candidate-20260809T120000Z-run-1")
	second, _ := Parse("linux-rhel-10.2-candidate-20260809T120000Z-run-2")
	firstName, _, _ := Clone(first, started, "a1b2c3d4")
	recomputed, _, _ := Clone(first, started, "a1b2c3d4")
	secondName, _, _ := Clone(second, started, "a1b2c3d4")
	if firstName != recomputed || firstName == secondName {
		t.Fatalf("first=%q recomputed=%q second=%q", firstName, recomputed, secondName)
	}
	if strings.Split(firstName, "-")[2] == strings.Split(secondName, "-")[2] {
		t.Fatal("different candidates produced the same truncated digest")
	}
}

func TestCloneRejectsInvalidNonceAndTime(t *testing.T) {
	candidate, _ := Parse("linux-rhel-10.2-candidate-20260809T120000Z-run-1")
	for _, nonce := range []string{"", "abcdefg", "abcdefghijkl", "aaaaaaaaaaaaaa", "a1b2c3d!"} {
		if _, _, err := Clone(candidate, time.Now(), nonce); err == nil {
			t.Fatalf("Clone() accepted nonce %q", nonce)
		}
	}
	if _, _, err := Clone(candidate, time.Time{}, "a1b2c3d4"); err == nil {
		t.Fatal("Clone() accepted zero start time")
	}
	if _, _, err := Clone(Candidate{Name: "not-a-candidate"}, time.Now(), "a1b2c3d4"); err == nil {
		t.Fatal("Clone() accepted invalid candidate")
	}
	if _, _, err := Control("unsafe name", "unsafe host"); err == nil {
		t.Fatal("Control() accepted unsafe validation identity")
	}
}

func TestVerifyClonesRejectsTampering(t *testing.T) {
	candidate := "linux-rhel-10.2-candidate-20260809T120000Z-run-1"
	parsed, _ := Parse(candidate)
	started := time.Date(2026, 8, 9, 13, 0, 0, 0, time.UTC)
	clone, hostname, _ := Clone(parsed, started, "a1b2c3d4")
	control, _, _ := Control(clone, hostname)
	if err := VerifyClones(candidate, "20260809T130000Z", clone, control); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ candidate, started, clone, control string }{
		{candidate + "x", "20260809T130000Z", clone, control},
		{candidate, "20260809T130001Z", clone, control},
		{candidate, "invalid", clone, control},
		{candidate, "20260809T130000Z", "x" + clone[1:], control},
		{candidate, "20260809T130000Z", clone, control + "c"},
	} {
		if err := VerifyClones(test.candidate, test.started, test.clone, test.control); err == nil {
			t.Fatalf("VerifyClones() accepted %+v", test)
		}
	}
}
