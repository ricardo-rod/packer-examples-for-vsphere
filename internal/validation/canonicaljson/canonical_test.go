package canonicaljson

import (
	"strings"
	"testing"
)

func TestMarshalCanonical(t *testing.T) {
	payload, err := Marshal(map[string]any{"z": map[string]any{"b": 1, "a": "<safe>"}, "a": true})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(payload), "{\"a\":true,\"z\":{\"a\":\"<safe>\",\"b\":1}}\n"; got != want {
		t.Fatalf("Marshal() = %q", got)
	}
}

func TestDecodeStrictRejectsNestedDuplicate(t *testing.T) {
	var target struct {
		Outer map[string]int `json:"outer"`
	}
	err := DecodeStrict([]byte(`{"outer":{"value":1,"value":2}}`), 1024, &target)
	if err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("error = %v", err)
	}
}
