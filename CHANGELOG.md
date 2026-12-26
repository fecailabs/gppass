# Changelog

## 0.1.0

Initial release.

- decrypt mode: AES-256-CBC decryption of GPP cpassword values with the MS-documented static key, zero IV, and PKCS7 padding removal.
- scan mode: recursive SYSVOL copy walk, XML parsing, and cpassword extraction across groups, scheduled tasks, services, data sources, and files preferences with decrypted secrets and username attributes.
- check mode: fast triage listing GPP XML files that still contain cpassword, with exit code 1 when findings exist.
- JSON output for all modes, report file output, quiet mode, no-color flag, and version flag.
- Modular internal packages: banner, cli, crypt, output, xmlscan.
- Deterministic offline test suite, pure Go standard library, zero third-party dependencies.
