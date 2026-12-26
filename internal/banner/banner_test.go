package banner

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrintWritesArtAndVersion(t *testing.T) {
	var buf bytes.Buffer
	Print(&buf, "0.1.0", false, false)
	out := buf.String()
	if !strings.Contains(out, "gppass 0.1.0") {
		t.Fatalf("banner missing version: %q", out)
	}
	if !strings.Contains(out, "____") {
		t.Fatalf("banner missing art: %q", out)
	}
}

func TestPrintQuietSuppressesOutput(t *testing.T) {
	var buf bytes.Buffer
	Print(&buf, "0.1.0", false, true)
	if buf.Len() != 0 {
		t.Fatalf("quiet banner wrote %d bytes, want 0", buf.Len())
	}
}

func TestPrintNoColorDropsEscapes(t *testing.T) {
	var plain, colored bytes.Buffer
	Print(&plain, "0.1.0", true, false)
	Print(&colored, "0.1.0", false, false)
	if strings.Contains(plain.String(), "\x1b[") {
		t.Fatalf("no-color banner contains escape: %q", plain.String())
	}
	if !strings.Contains(colored.String(), Cyan) {
		t.Fatalf("colored banner missing color escape: %q", colored.String())
	}
}
