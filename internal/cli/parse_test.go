package cli

import (
	"reflect"
	"testing"
)

func TestParseDecryptFlags(t *testing.T) {
	cfg, err := Parse("decrypt", []string{"-c", knownVector, "--json", "-q", "-nc", "-o", "report.json"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Mode != "decrypt" || cfg.CPassword != knownVector {
		t.Fatalf("config = %+v", cfg)
	}
	if !cfg.JSON || !cfg.Quiet || !cfg.NoColor || cfg.OutPath != "report.json" {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestParseLongAliases(t *testing.T) {
	cfg, err := Parse("scan", []string{"--quiet", "--no-color", "--output", "r.txt", "--cpassword", "abc", "/tmp/sysvol"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !cfg.Quiet || !cfg.NoColor || cfg.OutPath != "r.txt" {
		t.Fatalf("config = %+v", cfg)
	}
	scanCfg, err := Parse("decrypt", []string{"--cpassword", "abc"})
	if err != nil {
		t.Fatalf("Parse decrypt: %v", err)
	}
	if scanCfg.CPassword != "abc" {
		t.Fatalf("cpassword = %q, want abc", scanCfg.CPassword)
	}
}

func TestParseDecryptRequiresCpasswordFlag(t *testing.T) {
	if _, err := Parse("decrypt", nil); err == nil {
		t.Fatal("expected error when -c missing")
	}
	if _, err := Parse("decrypt", []string{"-c", "abc", "extra"}); err == nil {
		t.Fatal("expected error for positional argument with decrypt")
	}
}

func TestParseScanRequiresExactlyOnePath(t *testing.T) {
	if _, err := Parse("scan", nil); err == nil {
		t.Fatal("expected error when path missing")
	}
	if _, err := Parse("check", []string{"a", "b"}); err == nil {
		t.Fatal("expected error when extra path given")
	}
	cfg, err := Parse("check", []string{"/tmp/sysvol"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Target != "/tmp/sysvol" {
		t.Fatalf("target = %q", cfg.Target)
	}
}

func TestParseUnknownMode(t *testing.T) {
	if _, err := Parse("frobnicate", nil); err == nil {
		t.Fatal("expected error for unknown mode")
	}
}

func TestParseFlagsAfterPath(t *testing.T) {
	cfg, err := Parse("scan", []string{"/tmp/sysvol", "-json", "-q"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Target != "/tmp/sysvol" || !cfg.JSON || !cfg.Quiet {
		t.Fatalf("config = %+v", cfg)
	}
}

func TestSplitArgsMixedOrder(t *testing.T) {
	flags, positionals := splitArgs([]string{"/tmp/sysvol", "-q", "-c", "abc", "--output=out.txt", "extra"})
	wantFlags := []string{"-q", "-c", "abc", "--output=out.txt"}
	wantPositionals := []string{"/tmp/sysvol", "extra"}
	if !reflect.DeepEqual(flags, wantFlags) {
		t.Fatalf("flags = %v, want %v", flags, wantFlags)
	}
	if !reflect.DeepEqual(positionals, wantPositionals) {
		t.Fatalf("positionals = %v, want %v", positionals, wantPositionals)
	}
}

func TestSplitArgsTerminator(t *testing.T) {
	flags, positionals := splitArgs([]string{"-q", "--", "-weird-path"})
	if len(flags) != 1 || flags[0] != "-q" {
		t.Fatalf("flags = %v, want [-q]", flags)
	}
	if len(positionals) != 1 || positionals[0] != "-weird-path" {
		t.Fatalf("positionals = %v, want [-weird-path]", positionals)
	}
}
