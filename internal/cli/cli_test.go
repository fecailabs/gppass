package cli

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testKeyHex = "4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b"

const knownVector = "MSKOYU48nefM8oZj1e+LCCMJgoWbH5z6f0+OamE/7dU="
const knownPlaintext = "TestPassword123!"

func encryptForTest(t *testing.T, plaintext string) string {
	t.Helper()
	key, err := hex.DecodeString(testKeyHex)
	if err != nil {
		t.Fatalf("decode test key: %v", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes init: %v", err)
	}
	pad := block.BlockSize() - len(plaintext)%block.BlockSize()
	padded := make([]byte, 0, len(plaintext)+pad)
	padded = append(padded, plaintext...)
	for i := 0; i < pad; i++ {
		padded = append(padded, byte(pad))
	}
	iv := make([]byte, block.BlockSize())
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)
	return base64.StdEncoding.EncodeToString(ciphertext)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func fixtureTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	prefs := filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Machine", "Preferences")
	groups := `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC9D98D82}">
  <User name="helpdesk" uid="{B1A2B344-1B6B-4F31-9A5C-8B3F2A9D1E01}">
    <Properties action="U" cpassword="` + encryptForTest(t, "Sup3rSecret!") + `" userName="helpdesk"/>
  </User>
  <User name="plainuser" uid="{B1A2B344-1B6B-4F31-9A5C-8B3F2A9D1E02}">
    <Properties action="U" userName="plainuser"/>
  </User>
</Groups>
`
	tasks := `<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DB10}">
  <ImmediateTaskV2 name="NightlyBackup">
    <Properties name="NightlyBackup" runAs="CORP\svc_backup" cpassword="` + encryptForTest(t, "BackupPass7") + `"/>
  </ImmediateTaskV2>
</ScheduledTasks>
`
	writeFile(t, filepath.Join(prefs, "Groups", "groups.xml"), groups)
	writeFile(t, filepath.Join(prefs, "ScheduledTasks", "scheduledtasks.xml"), tasks)
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Machine", "unrelated.xml"), `<?xml version="1.0"?><Settings/>`)
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Machine", "notes.txt"), "cpassword is documented in MS-GPPREF")
	return root
}

func cleanTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	machine := filepath.Join(root, "SYSVOL", "corp.local", "Machine")
	writeFile(t, filepath.Join(machine, "Preferences", "Printers", "printers.xml"), `<?xml version="1.0"?><Printers/>`)
	writeFile(t, filepath.Join(machine, "notes.txt"), "no secrets here")
	return root
}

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

func TestMainVersionAsFirstArg(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"-version"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stdout.String() != "gppass 0.1.0\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMainVersionAfterMode(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"decrypt", "-c", knownVector, "-version"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stdout.String() != "gppass 0.1.0\n" {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestMainDecryptQuietPlaintext(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"decrypt", "-c", knownVector, "-q"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stdout.String() != knownPlaintext+"\n" {
		t.Fatalf("stdout = %q, want %q", stdout.String(), knownPlaintext+"\n")
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMainDecryptJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"decrypt", "-c", knownVector, "-json", "-q"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	want := "{\n  \"secret\": \"" + knownPlaintext + "\"\n}\n"
	if stdout.String() != want {
		t.Fatalf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestMainDecryptBadValueExitTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"decrypt", "-c", "not base64 !!"}, &stdout, &stderr); code != ExitError {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "gppass:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMainBannerControls(t *testing.T) {
	var loud, quiet, jsonBuf bytes.Buffer
	Main([]string{"decrypt", "-c", knownVector}, &loud, &bytes.Buffer{})
	if !strings.Contains(loud.String(), "____") || !strings.Contains(loud.String(), "gppass 0.1.0") {
		t.Fatalf("banner missing by default:\n%s", loud.String())
	}
	Main([]string{"decrypt", "-c", knownVector, "-q"}, &quiet, &bytes.Buffer{})
	if strings.Contains(quiet.String(), "____") {
		t.Fatalf("banner shown with -q:\n%s", quiet.String())
	}
	Main([]string{"decrypt", "-c", knownVector, "-json"}, &jsonBuf, &bytes.Buffer{})
	if strings.Contains(jsonBuf.String(), "____") {
		t.Fatalf("banner shown with -json:\n%s", jsonBuf.String())
	}
}

func TestMainScanQuietReportsFindings(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"scan", fixtureTree(t), "-q", "-nc"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	text := stdout.String()
	for _, want := range []string{
		"groups.xml",
		"scheduledtasks.xml",
		"users: helpdesk",
		"password: Sup3rSecret!",
		"users: CORP\\svc_backup",
		"password: BackupPass7",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("scan output missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "cpassword entries found") {
		t.Fatalf("quiet scan kept summary:\n%s", text)
	}
	if stderr.Len() != 0 {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

type scanPayload struct {
	Count    int `json:"count"`
	Findings []struct {
		File      string   `json:"file"`
		Element   string   `json:"element"`
		Users     []string `json:"users"`
		CPassword string   `json:"cpassword"`
		Secret    string   `json:"secret"`
	} `json:"findings"`
}

func TestMainScanJSONPayload(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"scan", fixtureTree(t), "-json", "-q"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	var payload scanPayload
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload.Count != 2 || len(payload.Findings) != 2 {
		t.Fatalf("payload count = %d findings = %d, want 2", payload.Count, len(payload.Findings))
	}
	if !strings.HasSuffix(payload.Findings[0].File, "groups.xml") {
		t.Fatalf("first file = %s", payload.Findings[0].File)
	}
	if payload.Findings[0].Secret != "Sup3rSecret!" || payload.Findings[0].Element != "Properties" {
		t.Fatalf("first finding = %+v", payload.Findings[0])
	}
	if len(payload.Findings[0].Users) != 1 || payload.Findings[0].Users[0] != "helpdesk" {
		t.Fatalf("first users = %v", payload.Findings[0].Users)
	}
	if !strings.HasSuffix(payload.Findings[1].File, "scheduledtasks.xml") {
		t.Fatalf("second file = %s", payload.Findings[1].File)
	}
	if payload.Findings[1].Secret != "BackupPass7" || payload.Findings[1].Users[0] != `CORP\svc_backup` {
		t.Fatalf("second finding = %+v", payload.Findings[1])
	}
}

func TestMainScanOutputFileFlag(t *testing.T) {
	root := fixtureTree(t)
	report := filepath.Join(t.TempDir(), "scan-report.json")
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"scan", root, "-json", "-o", report}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	content, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var payload scanPayload
	if err := json.Unmarshal(content, &payload); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if payload.Count != 2 {
		t.Fatalf("report count = %d, want 2", payload.Count)
	}
	if !strings.Contains(stdout.String(), "report written to "+report) {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestMainCheckExitOneWhenFound(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"check", fixtureTree(t), "-q"}, &stdout, &stderr); code != ExitFindings {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "groups.xml") {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestMainCheckExitZeroWhenClean(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"check", cleanTree(t), "-q"}, &stdout, &stderr); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestMainCheckJSONCount(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"check", fixtureTree(t), "-json", "-q"}, &stdout, &stderr); code != ExitFindings {
		t.Fatalf("exit = %d, want 1", code)
	}
	var payload struct {
		Count int      `json:"count"`
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload.Count != 2 || len(payload.Files) != 2 {
		t.Fatalf("payload = %+v", payload)
	}
}

func TestMainScanMissingPathExitTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if code := Main([]string{"scan", missing}, &stdout, &stderr); code != ExitError {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "gppass:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMainUnknownModeExitTwo(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main([]string{"frobnicate"}, &stdout, &stderr); code != ExitError {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestMainNoArgumentsUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Main(nil, &stdout, &stderr); code != ExitError {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q", stdout.String())
	}
}
