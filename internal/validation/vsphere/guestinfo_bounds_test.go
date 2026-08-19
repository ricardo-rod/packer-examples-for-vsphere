package vsphere

import (
	"strings"
	"testing"

	"github.com/ricardo-rod/packer-examples-for-vsphere/internal/validation/guestinfo"
)

func TestValidateGuestInfoEntriesRejectsOversize(t *testing.T) {
	entries := []guestinfo.Entry{{Key: "guestinfo.metadata", Value: strings.Repeat("A", 25*1024)}, {Key: "guestinfo.metadata.encoding", Value: "base64"}, {Key: "guestinfo.userdata", Value: "dGVzdA=="}, {Key: "guestinfo.userdata.encoding", Value: "base64"}}
	if err := validateGuestInfoEntries(entries); err == nil {
		t.Fatal("oversize ExtraConfig accepted")
	}
}
