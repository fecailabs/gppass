# gppass

Group Policy Preferences cpassword decryptor and SYSVOL scanner for authorised Active Directory assessments (Go).

## Features

- Decrypt any GPP `cpassword` value with AES-256-CBC using the key that Microsoft itself published in the Group Policy Preferences documentation, a zero IV, and PKCS7 padding removal.
- `scan` mode walks a copy of a SYSVOL tree, parses every XML file, and reports each `cpassword` attribute with its file, element name, username-bearing attributes, and the decrypted secret. Covers groups.xml style user accounts as well as ScheduledTasks, Services, DataSources, and Files preference entries, since any XML element carrying a `cpassword` attribute is detected.
- `check` mode is a fast triage pass that lists which GPP XML files still contain a `cpassword` attribute, prints a count, and exits with status 1 when anything is found so it can gate CI or reporting scripts.
- JSON output for every mode, machine readable and deterministic.
- Report redirection to a file, quiet mode, and optional ANSI colors that can be disabled.
- Pure Go standard library, zero third-party dependencies, fully offline.

## Install

```bash
go install github.com/fecailabs/gppass@latest
```

Or build from a checkout:

```bash
go build -o gppass .
```

## Usage

Decrypt a single `cpassword` value:

```bash
gppass decrypt -c "MSKOYU48nefM8oZj1e+LCCMJgoWbH5z6f0+OamE/7dU="
```

Scan a SYSVOL copy for every `cpassword` and decrypt it:

```bash
gppass scan /path/to/sysvol-copy
gppass scan /path/to/sysvol-copy -json -o findings.json
```

Quick triage of files that still contain a `cpassword` attribute:

```bash
gppass check /path/to/sysvol-copy
```

Print the version:

```bash
gppass -version
```

## Options

| Flag | Description |
| --- | --- |
| `-c <value>` | `cpassword` value to decrypt (decrypt mode) |
| `-json` | Emit JSON output instead of text |
| `-o, -output <path>` | Write the report to a file instead of stdout |
| `-q, -quiet` | Suppress banner and summary lines |
| `-nc, -no-color` | Disable ANSI colors |
| `-version` | Print version and exit |

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success, or no findings in check mode |
| 1 | Findings reported in check mode |
| 2 | Usage or runtime error |

## Background

Group Policy Preferences (GPP) allowed administrators to define local accounts, scheduled tasks, services, data sources, and file deployments that could embed a password. Those passwords were encrypted with AES-256-CBC using a static key and published in the Microsoft documentation for Group Policy Preferences (MS-GPPREF), with a zero initialization vector. Because the key shipped in public documentation, every `cpassword` value in any domain is reversible by any authenticated user; Microsoft removed the ability to set these passwords in security update MS14-025, but legacy XML files frequently remain in SYSVOL and keep working against environments where the attributes were already deployed.

GPP XML files live under every domain's SYSVOL share, typically at:

```
\\<domain>\SYSVOL\<domain>\Policies\{POLICY-GUID}\Machine\Preferences\
\\<domain>\SYSVOL\<domain>\Policies\{POLICY-GUID}\User\Preferences\
```

Commonly affected files include `Groups\groups.xml`, `ScheduledTasks\scheduledtasks.xml`, `Services\services.xml`, `DataSources\datasources.xml`, and `Files\files.xml`. gppass does not touch the network: point it at a copy of SYSVOL that you collected during the assessment.

## Scope

gppass is for authorised security testing and research. Only use it against systems you own or are explicitly permitted to assess. The tool performs local file analysis only and never connects to a domain controller.

## Development

```bash
gofmt -l .
go vet ./...
go test ./...
```

All tests are deterministic and run fully offline.

## License

MIT, see [LICENSE](LICENSE).
