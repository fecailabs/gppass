package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fecailabs/gppass/internal/xmlscan"
)

type Options struct {
	JSON    bool
	OutPath string
	Quiet   bool
	NoColor bool
}

const (
	Reset  = "\x1b[0m"
	Green  = "\x1b[32m"
	Yellow = "\x1b[33m"
	Cyan   = "\x1b[36m"
)

type decryptPayload struct {
	Secret string `json:"secret"`
}

type checkPayload struct {
	Count int      `json:"count"`
	Files []string `json:"files"`
}

func RenderDecrypt(secret string, opts Options) ([]byte, error) {
	if opts.JSON {
		return marshal(decryptPayload{Secret: secret})
	}
	return []byte(secret + "\n"), nil
}

func RenderScan(report xmlscan.Report, opts Options) ([]byte, error) {
	if opts.JSON {
		return marshal(report)
	}
	var b strings.Builder
	for _, finding := range report.Findings {
		fmt.Fprintf(&b, "file: %s\n", paint(finding.File, Cyan, opts))
		fmt.Fprintf(&b, "element: %s\n", finding.Element)
		fmt.Fprintf(&b, "users: %s\n", joinUsers(finding.Users))
		if finding.Error != "" {
			fmt.Fprintf(&b, "error: %s\n", finding.Error)
		} else {
			fmt.Fprintf(&b, "password: %s\n", paint(finding.Secret, Green, opts))
		}
		fmt.Fprintln(&b)
	}
	if !opts.Quiet {
		summary := fmt.Sprintf("%d cpassword entries found", report.Count)
		fmt.Fprintf(&b, "%s\n", paint(summary, Yellow, opts))
	}
	return []byte(b.String()), nil
}

func RenderCheck(files []string, opts Options) ([]byte, error) {
	if opts.JSON {
		return marshal(checkPayload{Count: len(files), Files: files})
	}
	var b strings.Builder
	for _, file := range files {
		fmt.Fprintf(&b, "%s\n", paint(file, Cyan, opts))
	}
	if !opts.Quiet {
		summary := fmt.Sprintf("%d files still contain cpassword", len(files))
		fmt.Fprintf(&b, "%s\n", paint(summary, Yellow, opts))
	}
	return []byte(b.String()), nil
}

func Emit(data []byte, opts Options, stdout io.Writer) error {
	if opts.OutPath != "" {
		if err := os.WriteFile(opts.OutPath, data, 0o600); err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		if !opts.Quiet {
			fmt.Fprintf(stdout, "report written to %s\n", opts.OutPath)
		}
		return nil
	}
	_, err := stdout.Write(data)
	return err
}

func marshal(payload any) ([]byte, error) {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func paint(text, color string, opts Options) string {
	if opts.NoColor {
		return text
	}
	return color + text + Reset
}

func joinUsers(users []string) string {
	if len(users) == 0 {
		return "(none)"
	}
	return strings.Join(users, ", ")
}
