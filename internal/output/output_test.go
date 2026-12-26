package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fecailabs/gppass/internal/xmlscan"
)

func sampleReport() xmlscan.Report {
	return xmlscan.Report{
		Count: 2,
		Findings: []xmlscan.Finding{
			{
				File:      "/sysvol/corp/Policies/{GUID}/Machine/Preferences/Groups/groups.xml",
				Element:   "Properties",
				Users:     []string{"helpdesk"},
				CPassword: "abc==",
				Secret:    "Sup3rSecret!",
			},
			{
				File:      "/sysvol/corp/Policies/{GUID}/Machine/Preferences/ScheduledTasks/scheduledtasks.xml",
				Element:   "Properties",
				Users:     []string{`CORP\svc_backup`},
				CPassword: "def==",
				Secret:    "BackupPass7",
			},
		},
	}
}

func TestRenderScanJSONShape(t *testing.T) {
	data, err := RenderScan(sampleReport(), Options{JSON: true})
	if err != nil {
		t.Fatalf("RenderScan: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload["count"] != float64(2) {
		t.Fatalf("json count = %v, want 2", payload["count"])
	}
	findings, ok := payload["findings"].([]any)
	if !ok || len(findings) != 2 {
		t.Fatalf("json findings = %v, want array of 2", payload["findings"])
	}
	first, ok := findings[0].(map[string]any)
	if !ok {
		t.Fatalf("finding type = %T, want object", findings[0])
	}
	if first["file"] != "/sysvol/corp/Policies/{GUID}/Machine/Preferences/Groups/groups.xml" {
		t.Fatalf("json file = %v", first["file"])
	}
	if first["element"] != "Properties" {
		t.Fatalf("json element = %v", first["element"])
	}
	if first["secret"] != "Sup3rSecret!" {
		t.Fatalf("json secret = %v", first["secret"])
	}
	if first["cpassword"] != "abc==" {
		t.Fatalf("json cpassword = %v", first["cpassword"])
	}
	users, ok := first["users"].([]any)
	if !ok || len(users) != 1 || users[0] != "helpdesk" {
		t.Fatalf("json users = %v, want [helpdesk]", first["users"])
	}
	if _, has := first["error"]; has {
		t.Fatal("json error key should be omitted when empty")
	}
}

func TestRenderScanTextBlocks(t *testing.T) {
	data, err := RenderScan(sampleReport(), Options{NoColor: true})
	if err != nil {
		t.Fatalf("RenderScan: %v", err)
	}
	text := string(data)
	for _, want := range []string{
		"file: /sysvol/corp/Policies/{GUID}/Machine/Preferences/Groups/groups.xml",
		"element: Properties",
		"users: helpdesk",
		"password: Sup3rSecret!",
		"users: CORP\\svc_backup",
		"password: BackupPass7",
		"2 cpassword entries found",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("scan text missing %q:\n%s", want, text)
		}
	}
}

func TestRenderScanQuietDropsSummary(t *testing.T) {
	data, err := RenderScan(sampleReport(), Options{Quiet: true, NoColor: true})
	if err != nil {
		t.Fatalf("RenderScan: %v", err)
	}
	if strings.Contains(string(data), "cpassword entries found") {
		t.Fatalf("quiet scan kept summary:\n%s", string(data))
	}
	if !strings.Contains(string(data), "password: Sup3rSecret!") {
		t.Fatalf("quiet scan lost findings:\n%s", string(data))
	}
}

func TestRenderScanColorControls(t *testing.T) {
	colored, err := RenderScan(sampleReport(), Options{})
	if err != nil {
		t.Fatalf("RenderScan: %v", err)
	}
	if !strings.Contains(string(colored), Green+"Sup3rSecret!"+Reset) {
		t.Fatalf("colored scan missing green password:\n%s", string(colored))
	}
	plain, err := RenderScan(sampleReport(), Options{NoColor: true})
	if err != nil {
		t.Fatalf("RenderScan: %v", err)
	}
	if strings.Contains(string(plain), "\x1b[") {
		t.Fatalf("no-color scan contains escapes:\n%s", string(plain))
	}
}

func TestRenderScanJSONNeverColored(t *testing.T) {
	data, err := RenderScan(sampleReport(), Options{JSON: true})
	if err != nil {
		t.Fatalf("RenderScan: %v", err)
	}
	if strings.Contains(string(data), "\x1b[") {
		t.Fatalf("json output colored:\n%s", string(data))
	}
}

func TestRenderCheckJSONAndText(t *testing.T) {
	files := []string{"/a/groups.xml", "/b/scheduledtasks.xml"}
	jsonData, err := RenderCheck(files, Options{JSON: true})
	if err != nil {
		t.Fatalf("RenderCheck: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(jsonData, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload["count"] != float64(2) {
		t.Fatalf("json count = %v, want 2", payload["count"])
	}
	list, ok := payload["files"].([]any)
	if !ok || len(list) != 2 || list[0] != "/a/groups.xml" {
		t.Fatalf("json files = %v", payload["files"])
	}
	textData, err := RenderCheck(files, Options{NoColor: true})
	if err != nil {
		t.Fatalf("RenderCheck: %v", err)
	}
	text := string(textData)
	if !strings.Contains(text, "/a/groups.xml\n/b/scheduledtasks.xml\n2 files still contain cpassword\n") {
		t.Fatalf("check text = %q", text)
	}
}

func TestRenderDecryptTextAndJSON(t *testing.T) {
	text, err := RenderDecrypt("TestPassword123!", Options{})
	if err != nil {
		t.Fatalf("RenderDecrypt: %v", err)
	}
	if string(text) != "TestPassword123!\n" {
		t.Fatalf("decrypt text = %q", string(text))
	}
	jsonData, err := RenderDecrypt("TestPassword123!", Options{JSON: true})
	if err != nil {
		t.Fatalf("RenderDecrypt: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(jsonData, &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if payload["secret"] != "TestPassword123!" {
		t.Fatalf("json secret = %v", payload["secret"])
	}
}

func TestEmitWritesFileWithNote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	var stdout bytes.Buffer
	err := Emit([]byte("payload"), Options{OutPath: path}, &stdout)
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	content, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatalf("read report: %v", readErr)
	}
	if string(content) != "payload" {
		t.Fatalf("report content = %q", string(content))
	}
	if !strings.Contains(stdout.String(), "report written to "+path) {
		t.Fatalf("stdout note = %q", stdout.String())
	}
}

func TestEmitQuietSuppressesNote(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.txt")
	var stdout bytes.Buffer
	if err := Emit([]byte("payload"), Options{OutPath: path, Quiet: true}, &stdout); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("quiet emit wrote %q", stdout.String())
	}
}

func TestEmitDefaultsToStdout(t *testing.T) {
	var stdout bytes.Buffer
	if err := Emit([]byte("direct"), Options{}, &stdout); err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if stdout.String() != "direct" {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestEmitBadPathErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "missing-dir", "report.txt")
	var stdout bytes.Buffer
	if err := Emit([]byte("x"), Options{OutPath: bad}, &stdout); err == nil {
		t.Fatal("expected error writing into missing directory")
	}
}
