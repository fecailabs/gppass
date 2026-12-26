package banner

import (
	"fmt"
	"io"
)

const Art = `  ____ ____  ____    _    ____
 / ___|  _ \|  _ \  / \  |  _ \
| |  _| |_) | |_) |/ _ \ | |_) |
| |_| |  __/|  __// ___ \|  __/
 \____|_|   |_|  /_/   \_\_|    `

const (
	Reset = "\x1b[0m"
	Cyan  = "\x1b[36m"
)

func Print(w io.Writer, version string, noColor, quiet bool) {
	if quiet {
		return
	}
	if noColor {
		fmt.Fprintf(w, "%s\n", Art)
	} else {
		fmt.Fprintf(w, "%s%s%s\n", Cyan, Art, Reset)
	}
	fmt.Fprintf(w, "gppass %s - GPP cpassword decryptor and SYSVOL scanner\n\n", version)
}
