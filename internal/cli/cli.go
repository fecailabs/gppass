package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/gppass/internal/banner"
	"github.com/fecailabs/gppass/internal/crypt"
	"github.com/fecailabs/gppass/internal/output"
	"github.com/fecailabs/gppass/internal/xmlscan"
)

const Version = "0.1.0"

const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2
)

type Config struct {
	Mode      string
	CPassword string
	Target    string
	JSON      bool
	OutPath   string
	Quiet     bool
	NoColor   bool
	Version   bool
}

func Main(argv []string, stdout, stderr io.Writer) int {
	if len(argv) == 0 {
		usage(stderr)
		return ExitError
	}
	if argv[0] == "-version" || argv[0] == "--version" {
		printVersion(stdout)
		return ExitOK
	}
	cfg, err := Parse(argv[0], argv[1:])
	if err != nil {
		fmt.Fprintf(stderr, "gppass: %v\n\n", err)
		usage(stderr)
		return ExitError
	}
	if cfg.Version {
		printVersion(stdout)
		return ExitOK
	}
	opts := output.Options{
		JSON:    cfg.JSON,
		OutPath: cfg.OutPath,
		Quiet:   cfg.Quiet,
		NoColor: cfg.NoColor,
	}
	banner.Print(stdout, Version, opts.NoColor, opts.Quiet || opts.JSON)
	switch cfg.Mode {
	case "decrypt":
		return runDecrypt(cfg, opts, stdout, stderr)
	case "scan":
		return runScan(cfg, opts, stdout, stderr)
	case "check":
		return runCheck(cfg, opts, stdout, stderr)
	}
	usage(stderr)
	return ExitError
}

func Parse(mode string, rest []string) (Config, error) {
	fs := flag.NewFlagSet("gppass", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	jsonFlag := fs.Bool("json", false, "emit JSON output")
	outShort := fs.String("o", "", "write the report to a file")
	outLong := fs.String("output", "", "write the report to a file")
	quietShort := fs.Bool("q", false, "quiet output")
	quietLong := fs.Bool("quiet", false, "quiet output")
	ncShort := fs.Bool("nc", false, "disable ANSI colors")
	ncLong := fs.Bool("no-color", false, "disable ANSI colors")
	version := fs.Bool("version", false, "print version and exit")
	cShort := fs.String("c", "", "cpassword value")
	cLong := fs.String("cpassword", "", "cpassword value")
	flags, positionals := splitArgs(rest)
	if err := fs.Parse(flags); err != nil {
		return Config{}, err
	}
	cfg := Config{
		Mode:    mode,
		JSON:    *jsonFlag,
		OutPath: pick(*outLong, *outShort),
		Quiet:   *quietShort || *quietLong,
		NoColor: *ncShort || *ncLong,
		Version: *version,
	}
	switch mode {
	case "decrypt":
		cfg.CPassword = pick(*cLong, *cShort)
		if cfg.CPassword == "" {
			return Config{}, fmt.Errorf("decrypt requires -c <cpassword>")
		}
		if len(positionals) != 0 {
			return Config{}, fmt.Errorf("decrypt takes no positional arguments")
		}
	case "scan", "check":
		if len(positionals) != 1 {
			return Config{}, fmt.Errorf("%s requires exactly one path argument", mode)
		}
		cfg.Target = positionals[0]
	default:
		return Config{}, fmt.Errorf("unknown mode %q", mode)
	}
	return cfg, nil
}

func splitArgs(args []string) ([]string, []string) {
	flags := []string{}
	positionals := []string{}
	valueFlags := map[string]bool{"c": true, "cpassword": true, "o": true, "output": true}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if len(arg) < 2 || !strings.HasPrefix(arg, "-") {
			positionals = append(positionals, arg)
			continue
		}
		name := strings.TrimLeft(arg, "-")
		flags = append(flags, arg)
		if valueFlags[name] && !strings.Contains(arg, "=") && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}
	return flags, positionals
}

func runDecrypt(cfg Config, opts output.Options, stdout, stderr io.Writer) int {
	secret, err := crypt.Decrypt(cfg.CPassword)
	if err != nil {
		fmt.Fprintf(stderr, "gppass: %v\n", err)
		return ExitError
	}
	return emitReport(func() ([]byte, error) { return output.RenderDecrypt(secret, opts) }, opts, stdout, stderr)
}

func runScan(cfg Config, opts output.Options, stdout, stderr io.Writer) int {
	report, err := xmlscan.Scan(cfg.Target)
	if err != nil {
		fmt.Fprintf(stderr, "gppass: %v\n", err)
		return ExitError
	}
	return emitReport(func() ([]byte, error) { return output.RenderScan(report, opts) }, opts, stdout, stderr)
}

func runCheck(cfg Config, opts output.Options, stdout, stderr io.Writer) int {
	files, err := xmlscan.Check(cfg.Target)
	if err != nil {
		fmt.Fprintf(stderr, "gppass: %v\n", err)
		return ExitError
	}
	exitCode := ExitOK
	if len(files) > 0 {
		exitCode = ExitFindings
	}
	emitCode := emitReport(func() ([]byte, error) { return output.RenderCheck(files, opts) }, opts, stdout, stderr)
	if emitCode != ExitOK {
		return emitCode
	}
	return exitCode
}

func emitReport(render func() ([]byte, error), opts output.Options, stdout, stderr io.Writer) int {
	data, err := render()
	if err != nil {
		fmt.Fprintf(stderr, "gppass: %v\n", err)
		return ExitError
	}
	if err := output.Emit(data, opts, stdout); err != nil {
		fmt.Fprintf(stderr, "gppass: %v\n", err)
		return ExitError
	}
	return ExitOK
}

func pick(preferred, fallback string) string {
	if preferred != "" {
		return preferred
	}
	return fallback
}

func printVersion(w io.Writer) {
	fmt.Fprintf(w, "gppass %s\n", Version)
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `gppass %s - GPP cpassword decryptor and SYSVOL scanner

Usage:
  gppass decrypt -c <cpassword>
  gppass scan <path-to-sysvol-copy>
  gppass check <path-to-sysvol-copy>

Modes:
  decrypt  decrypt a single cpassword value
  scan     walk a SYSVOL copy and decrypt every cpassword found
  check    list GPP XML files that still contain cpassword

Flags:
  -c <value>       cpassword value to decrypt
  -json            emit JSON output
  -o, -output      write the report to a file
  -q, -quiet       suppress banner and summaries
  -nc, -no-color   disable ANSI colors
  -version         print version and exit

Exit codes:
  0  success, or no findings in check mode
  1  findings reported in check mode
  2  usage or runtime error
`, Version)
}
