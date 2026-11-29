package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"osintmap/internal/product"
)

// CLI banner policy
// -----------------
// * Banners are a presentation surface of the shared product identity; every
//   string below is read from internal/product so the CLI can never drift.
// * Banners are plain box-drawing text. No ANSI escapes are emitted, so
//   redirected/captured output stays clean and terminal-width friendly.
// * The compact banner opens normal command output. It is suppressed when the
//   caller asks for --quiet/-q. Quiet is detected from the RAW arguments in
//   Run() rather than from the logger: the logger is constructed inside each
//   command only after flags are parsed, and inspecting (never consuming) the
//   raw args keeps the interleaved flag parser in cli.go untouched. This is
//   what keeps scripts parseable in the documented quiet mode.
// * The full banner is the identity block for the `version` surface (`help`
//   uses the compact form). It honours --quiet in the same way: with -q/--quiet
//   present the identity art is skipped and only the data block is printed.
// * Commands whose stdout is deliberately machine-parsed (currently `trend`,
//   which emits aligned tables and CSV) write their compact branding to
//   stderr instead, so piping stdout stays byte-for-byte parseable.

// bannerMark is the node at the centre of the signal/map emblem.
const bannerMark = "◉"

// fullBannerArt is an original node-and-orbit motif: a central observation
// point ringed by concentric signal arcs and drift markers. It is deliberately
// not a figlet-style vendor wordmark.
const fullBannerArt = `        ╭──────────────╮
     ╭──┤      ◉       ├──╮
  ╭──┤  ╰──────────────╯  ├──╮
  ╰──┤  ·    ·    ·    ·  ├──╯
     ╰──┤              ├──╯
        ╰──────────────╯
`

// printBanner writes the full branded identity block for a named module,
// e.g. "Version" or "Help". All fields come from internal/product.
func printBanner(w io.Writer, module string) {
	fmt.Fprint(w, fullBannerArt)
	fmt.Fprintf(w, "   %s\n", product.Name)
	fmt.Fprintf(w, "   %s\n", product.Tagline)
	fmt.Fprintln(w, "   ──────────────────────────────────────────────────────────────")
	fmt.Fprintf(w, "   %-9s %s\n", "Version", product.Version)
	fmt.Fprintf(w, "   %-9s %s\n", "Module", module)
	fmt.Fprintf(w, "   %-9s %s\n", "Creator", product.Author)
	fmt.Fprintf(w, "   %-9s %s\n", "GitHub", product.GitHub)
	fmt.Fprintf(w, "   %-9s %s\n", "Website", product.Website)
	fmt.Fprintln(w)
}

// printCompact writes the one-line branded opener used at the start of normal
// command output. It stays under 78 columns for every known module name.
func printCompact(w io.Writer, module string) {
	fmt.Fprintf(w, "%s %s v%s · %s · %s\n",
		bannerMark, product.Name, product.Version, module, product.Tagline)
}

// machineReadableRequested reports whether the raw arguments ask for a
// machine-parsed output format. Branding is written to stderr in that case so
// stdout stays byte-for-byte parseable, exactly as for `trend`.
func machineReadableRequested(args []string) bool {
	for i, arg := range args {
		switch {
		case arg == "--json", arg == "-json":
			return true
		case arg == "--csv", arg == "-csv":
			return true
		case strings.HasPrefix(arg, "--format="), strings.HasPrefix(arg, "-format="):
			v := strings.ToLower(strings.SplitN(arg, "=", 2)[1])
			if v == "json" || v == "csv" {
				return true
			}
		case (arg == "--format" || arg == "-format") && i+1 < len(args):
			v := strings.ToLower(args[i+1])
			if v == "json" || v == "csv" {
				return true
			}
		}
	}
	return false
}

// quietRequested reports whether -q/--quiet appears in the raw argument list.
// Both spellings are registered as booleans on every command; the explicit
// "=false" form is honoured so a caller can override an earlier setting.
func quietRequested(args []string) bool {
	for _, arg := range args {
		switch {
		case arg == "-q", arg == "--quiet":
			return true
		case strings.HasPrefix(arg, "-q="), strings.HasPrefix(arg, "--quiet="):
			value := strings.SplitN(arg, "=", 2)[1]
			if enabled, err := strconv.ParseBool(value); err == nil && enabled {
				return true
			}
		}
	}
	return false
}
