package xmlscan

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testKeyHex = "4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b"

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
	padded = append(padded, bytes.Repeat([]byte{byte(pad)}, pad)...)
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

func scanTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	prefs := filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Machine", "Preferences")
	helpdeskCP := encryptForTest(t, "Sup3rSecret!")
	auditCP := encryptForTest(t, "Aud1tPass9")
	backupCP := encryptForTest(t, "BackupPass7")
	reportCP := encryptForTest(t, "SvcReport42")
	groups := `<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC9D98D82}">
  <User clsid="{DF5F1855-51E0-4d21-9502-F8B9A5AA97A4}" name="helpdesk" uid="{B1A2B344-1B6B-4F31-9A5C-8B3F2A9D1E01}">
    <Properties action="U" fullName="" description="" cpassword="` + helpdeskCP + `" changeLogon="0" userName="helpdesk"/>
  </User>
  <User clsid="{DF5F1855-51E0-4d21-9502-F8B9A5AA97A4}" name="plainuser" uid="{B1A2B344-1B6B-4F31-9A5C-8B3F2A9D1E02}">
    <Properties action="U" fullName="" description="" userName="plainuser"/>
  </User>
  <User clsid="{DF5F1855-51E0-4d21-9502-F8B9A5AA97A4}" name="audit" uid="{B1A2B344-1B6B-4F31-9A5C-8B3F2A9D1E03}">
    <Properties action="U" fullName="" description="" cpassword="` + auditCP + `" userName="audit"/>
  </User>
  <User clsid="{DF5F1855-51E0-4d21-9502-F8B9A5AA97A4}" name="blankcp" uid="{B1A2B344-1B6B-4F31-9A5C-8B3F2A9D1E04}">
    <Properties action="U" fullName="" description="" cpassword="" userName="blankcp"/>
  </User>
</Groups>
`
	tasks := `<?xml version="1.0" encoding="utf-8"?>
<ScheduledTasks clsid="{CC63F200-7309-4ba0-B154-A71CD118DB10}">
  <ImmediateTaskV2 clsid="{9756B581-BF8C-48c2-9FF4-29FB35FE8B44}" name="NightlyBackup">
    <Properties name="NightlyBackup" runAs="CORP\svc_backup" cpassword="` + backupCP + `" startTime="2026-01-01T00:00:00"/>
  </ImmediateTaskV2>
</ScheduledTasks>
`
	services := `<?xml version="1.0" encoding="utf-8"?>
<NTServices clsid="{22AF77B2-442F-4f6b-BFC5-7D4FE3FC6F89}">
  <NTService clsid="{4FB907EA-8543-4AE5-A378-6F5F32E92D56}" name="ReportSvc">
    <Properties name="ReportSvc" serviceName="ReportSvc" serviceAccount="CORP\svc_report" cpassword="` + reportCP + `"/>
  </NTService>
</NTServices>
`
	writeFile(t, filepath.Join(prefs, "Groups", "groups.xml"), groups)
	writeFile(t, filepath.Join(prefs, "ScheduledTasks", "scheduledtasks.xml"), tasks)
	writeFile(t, filepath.Join(prefs, "Services", "services.xml"), services)
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Machine", "notes.txt"), "note: cpassword attribute lives in GPP XML files")
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{31B2F340-016D-11D2-945F-00C04FB984F9}", "Machine", "unrelated.xml"), `<?xml version="1.0"?><AppSettings><add key="theme" value="dark"/></AppSettings>`)
	return root
}

func TestScanReportsCpasswordEntries(t *testing.T) {
	report, err := Scan(scanTree(t))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if report.Count != 4 || len(report.Findings) != 4 {
		t.Fatalf("Scan count = %d, want 4: %+v", report.Count, report.Findings)
	}
	helpdesk := report.Findings[0]
	audit := report.Findings[1]
	tasks := report.Findings[2]
	services := report.Findings[3]
	if !strings.HasSuffix(helpdesk.File, "groups.xml") || !strings.HasSuffix(audit.File, "groups.xml") {
		t.Fatalf("first two files = %s, %s, want groups.xml twice", helpdesk.File, audit.File)
	}
	if helpdesk.Element != "Properties" || audit.Element != "Properties" {
		t.Fatalf("groups elements = %q, %q, want Properties twice", helpdesk.Element, audit.Element)
	}
	if len(helpdesk.Users) != 1 || helpdesk.Users[0] != "helpdesk" {
		t.Fatalf("groups users = %v, want [helpdesk]", helpdesk.Users)
	}
	if helpdesk.Secret != "Sup3rSecret!" || helpdesk.Error != "" {
		t.Fatalf("groups secret = %q error = %q", helpdesk.Secret, helpdesk.Error)
	}
	if len(audit.Users) != 1 || audit.Users[0] != "audit" || audit.Secret != "Aud1tPass9" {
		t.Fatalf("audit finding users = %v secret = %q", audit.Users, audit.Secret)
	}
	if !strings.HasSuffix(tasks.File, "scheduledtasks.xml") {
		t.Fatalf("third file = %s, want scheduledtasks.xml", tasks.File)
	}
	if len(tasks.Users) != 1 || tasks.Users[0] != `CORP\svc_backup` {
		t.Fatalf("tasks users = %v, want [CORP\\svc_backup]", tasks.Users)
	}
	if tasks.Secret != "BackupPass7" || tasks.Element != "Properties" {
		t.Fatalf("tasks element = %q secret = %q", tasks.Element, tasks.Secret)
	}
	if !strings.HasSuffix(services.File, "services.xml") {
		t.Fatalf("fourth file = %s, want services.xml", services.File)
	}
	if len(services.Users) != 1 || services.Users[0] != `CORP\svc_report` {
		t.Fatalf("services users = %v, want [CORP\\svc_report]", services.Users)
	}
	if services.Secret != "SvcReport42" || services.Element != "Properties" {
		t.Fatalf("services element = %q secret = %q", services.Element, services.Secret)
	}
	for _, finding := range report.Findings {
		if strings.HasSuffix(finding.File, "notes.txt") || strings.HasSuffix(finding.File, "unrelated.xml") {
			t.Fatalf("unexpected finding in %s", finding.File)
		}
	}
}

func TestScanDeterministicOrder(t *testing.T) {
	firstRoot := scanTree(t)
	first, err := Scan(firstRoot)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	secondRoot := scanTree(t)
	second, err := Scan(secondRoot)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(first.Findings) != len(second.Findings) {
		t.Fatalf("finding counts differ: %d vs %d", len(first.Findings), len(second.Findings))
	}
	for i := range first.Findings {
		firstRel := strings.TrimPrefix(first.Findings[i].File, firstRoot)
		secondRel := strings.TrimPrefix(second.Findings[i].File, secondRoot)
		if firstRel != secondRel {
			t.Fatalf("order differs at %d: %q vs %q", i, firstRel, secondRel)
		}
	}
	if !strings.HasSuffix(first.Findings[0].File, "groups.xml") {
		t.Fatalf("first finding file = %s, want groups.xml", first.Findings[0].File)
	}
	if !strings.HasSuffix(first.Findings[len(first.Findings)-1].File, "services.xml") {
		t.Fatalf("last finding file = %s, want services.xml", first.Findings[len(first.Findings)-1].File)
	}
}

func TestScanSkipsMalformedXML(t *testing.T) {
	root := t.TempDir()
	prefs := filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{GUID}", "Machine", "Preferences")
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{GUID}", "Machine", "broken.xml"),
		`<?xml version="1.0"?><Groups><User name="ghost" cpassword="`)
	validCP := encryptForTest(t, "ValidPass0")
	writeFile(t, filepath.Join(prefs, "Groups", "groups.xml"),
		`<?xml version="1.0"?><Groups><User name="svc"><Properties action="U" cpassword="`+validCP+`" userName="svc"/></User></Groups>`)
	report, err := Scan(root)
	if err != nil {
		t.Fatalf("Scan must skip malformed files: %v", err)
	}
	if report.Count != 1 || len(report.Findings) != 1 {
		t.Fatalf("Scan count = %d, want 1: %+v", report.Count, report.Findings)
	}
	if strings.HasSuffix(report.Findings[0].File, "broken.xml") {
		t.Fatalf("malformed file reported: %s", report.Findings[0].File)
	}
	if report.Findings[0].Secret != "ValidPass0" {
		t.Fatalf("secret = %q, want ValidPass0", report.Findings[0].Secret)
	}
}

func TestScanMissingRootErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := Scan(missing); err == nil {
		t.Fatal("expected error for missing root")
	}
	if _, err := Check(missing); err == nil {
		t.Fatal("expected error for missing root")
	}
}

func checkTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	prefs := filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Machine", "Preferences")
	writeFile(t, filepath.Join(prefs, "DataSources", "datasources.xml"),
		`<?xml version="1.0"?><DataSources><DataSource name="ReportDSN"><Properties dsnName="ReportDSN" username="CORP\svc_report" cpassword="`+encryptForTest(t, "DsnPass55")+`"/></DataSource></DataSources>`)
	writeFile(t, filepath.Join(prefs, "Groups", "groups.xml"),
		`<?xml version="1.0"?><Groups><User name="svc"><Properties action="U" cpassword="`+encryptForTest(t, "GroupPass1")+`" userName="svc"/></User></Groups>`)
	writeFile(t, filepath.Join(prefs, "Printers", "printers.xml"),
		`<?xml version="1.0"?><Printers><SharedPrinter name="HQ-PRN01"><Properties port="9100"/></SharedPrinter></Printers>`)
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Machine", "notes.txt"), "cpassword mentioned in plain text")
	writeFile(t, filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Machine", "unrelated.xml"), `<?xml version="1.0"?><Settings/>`)
	return root
}

func TestCheckListsFilesWithCpassword(t *testing.T) {
	root := checkTree(t)
	files, err := Check(root)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	datasources := filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Machine", "Preferences", "DataSources", "datasources.xml")
	groups := filepath.Join(root, "SYSVOL", "corp.local", "Policies", "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "Machine", "Preferences", "Groups", "groups.xml")
	want := []string{datasources, groups}
	if len(files) != len(want) {
		t.Fatalf("Check = %v, want %v", files, want)
	}
	for i := range want {
		if files[i] != want[i] {
			t.Fatalf("Check[%d] = %s, want %s", i, files[i], want[i])
		}
	}
}

func TestCheckCleanTreeReturnsEmpty(t *testing.T) {
	root := t.TempDir()
	prefs := filepath.Join(root, "SYSVOL", "corp.local", "Machine")
	writeFile(t, filepath.Join(prefs, "printers.xml"), `<?xml version="1.0"?><Printers/>`)
	writeFile(t, filepath.Join(prefs, "notes.txt"), "no secrets here")
	files, err := Check(root)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(files) != 0 {
		t.Fatalf("Check = %v, want empty", files)
	}
}
