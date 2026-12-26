package xmlscan

import (
	"bytes"
	"encoding/xml"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/fecailabs/gppass/internal/crypt"
)

type Finding struct {
	File      string   `json:"file"`
	Element   string   `json:"element"`
	Users     []string `json:"users"`
	CPassword string   `json:"cpassword"`
	Secret    string   `json:"secret"`
	Error     string   `json:"error,omitempty"`
}

type Report struct {
	Count    int       `json:"count"`
	Findings []Finding `json:"findings"`
}

var userAttrs = []string{"username", "runas", "user", "account", "accountname", "serviceaccount", "userid"}

func Scan(root string) (Report, error) {
	report := Report{Findings: []Finding{}}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == root {
				return walkErr
			}
			return nil
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".xml") {
			return nil
		}
		findings, parseErr := scanFile(path)
		if parseErr != nil {
			return nil
		}
		report.Findings = append(report.Findings, findings...)
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	report.Count = len(report.Findings)
	return report, nil
}

func Check(root string) ([]string, error) {
	files := []string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == root {
				return walkErr
			}
			return nil
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".xml") {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil || !bytes.Contains(data, []byte("cpassword")) {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

func scanFile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var findings []Finding
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return findings, nil
		}
		if err != nil {
			return nil, err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		cpassword := attrValue(start, "cpassword")
		if cpassword == "" {
			continue
		}
		finding := Finding{
			File:      path,
			Element:   start.Name.Local,
			Users:     userNames(start),
			CPassword: cpassword,
		}
		secret, decryptErr := crypt.Decrypt(cpassword)
		if decryptErr != nil {
			finding.Error = decryptErr.Error()
		} else {
			finding.Secret = secret
		}
		findings = append(findings, finding)
	}
}

func attrValue(start xml.StartElement, name string) string {
	for _, attr := range start.Attr {
		if strings.EqualFold(attr.Name.Local, name) {
			return attr.Value
		}
	}
	return ""
}

func userNames(start xml.StartElement) []string {
	users := []string{}
	for _, want := range userAttrs {
		for _, attr := range start.Attr {
			if strings.EqualFold(attr.Name.Local, want) && attr.Value != "" && !seen(users, attr.Value) {
				users = append(users, attr.Value)
			}
		}
	}
	if len(users) == 0 {
		for _, attr := range start.Attr {
			if strings.EqualFold(attr.Name.Local, "name") && attr.Value != "" {
				users = append(users, attr.Value)
				break
			}
		}
	}
	return users
}

func seen(users []string, value string) bool {
	for _, user := range users {
		if user == value {
			return true
		}
	}
	return false
}
