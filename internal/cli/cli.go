// Package cli implements the osintmap command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"

	"osintmap/internal/config"
	"osintmap/internal/logger"
	"osintmap/internal/product"
	"osintmap/internal/scan"
	"osintmap/internal/store"
)

const usageText = `osintmap - OSINTMAP Attack Surface Intelligence Platform (passive by default)

USAGE
  osintmap <command> [arguments] [flags]

COMMANDS
  scan <domain>        Discover hosts, DNS, certificates, registration; analyse; write reports
  lookalike <domain>   Find registered typosquat / homoglyph domains (mail, certificates)
  diff <domain>        Show what changed between two stored scans
  report <domain>      Re-render reports from a stored scan
  leaks <domain>       Correlate a stored scan with public leak/exposure data; risk scores
  email <file|folder>  Analyse phishing e-mails (.eml): auth, spoofing, IOCs, campaigns
  ui                   Browse scans, graphs, diffs and e-mail campaigns in a local web UI
  history <domain>     List stored scans
  trend <domain>       Risk, hosts, findings and changes across stored scans (--csv)
  ipintel <ip>         IP/ASN intelligence: classification, PTR, RDAP, RIPEstat (--no-net)
  investigate <domain> Evidence-aware relationships and investigation paths (offline)
  timeline <domain>    Historical observations, changes and investigation events
  evidence <domain>    Evidence provenance: show/export/verify/lineage/quality
  sources              Source reliability, status and provider disagreements
  case                 Local investigation workspaces and case management
  prioritize <domain>  Transparent, explainable investigation prioritization
  replay <domain>      Reproducibility manifest / offline replay verification
  compare <domain>     Compare two investigations for reproducibility
  coverage <domain>    OSINT coverage, blind spots and data gaps
  final-report <domain> Compose all phases into one offline report folder
  verify <folder>      Check a report folder against its SHA256SUMS.txt
  init                 Write a default osintmap.json config file
  version              Show version information
  help                 Show this help

COMMON FLAGS (most scan/analysis commands; check each command's --help)
  -q, --quiet          One-line result and errors only
  -v, --verbose        Show every source, query and finding as it happens
  --config <file>      Config file (default: ./osintmap.json or the user config dir)
  --out <dir>          Reports directory (default: ~/reports; relative paths resolve under home)
  --dns-server <ip>    Use a specific DNS resolver, e.g. 1.1.1.1
  --workers <n>        Parallel workers (default: 20)

EXAMPLES
  osintmap scan example.com
  osintmap scan example.com --report txt,html --lookalikes
  osintmap scan example.com --probe            (contacts the target: only with permission)
  osintmap lookalike example.com --certs
  osintmap scan example.com --leaks --report all     (txt, html and pdf)
  osintmap email suspicious.eml
  osintmap email ./inbox/ --recursive --workers 8 --min-score 60
  osintmap ui                                          (http://127.0.0.1:8787, local only)
  osintmap diff example.com
  osintmap verify reports/example.com/2026-11-02_1530

Passive by default: no packets reach the target unless you pass --probe.
Use only on domains you own or are authorised to assess.
`

// commandModules maps a dispatched command to the module name shown in the
// compact banner. Keeping this table here gives a single branding dispatch
// point in Run() instead of touching every cmd* function.
var commandModules = map[string]string{
	"scan":         "Scan",
	"lookalike":    "Lookalike",
	"diff":         "Diff",
	"report":       "Report",
	"leaks":        "Leaks",
	"email":        "Email",
	"ui":           "UI",
	"history":      "History",
	"trend":        "Trend",
	"ipintel":      "IPIntel",
	"investigate":  "Investigate",
	"timeline":     "Timeline",
	"evidence":     "Evidence",
	"sources":      "Sources",
	"case":         "Case",
	"prioritize":   "Prioritize",
	"replay":       "Replay",
	"compare":      "Compare",
	"coverage":     "Coverage",
	"final-report": "Final Report",
	"verify":       "Verify",
	"init":         "Init",
}

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	cmd, rest := args[0], args[1:]

	// One branding dispatch point for the compact banner. Raw args are only
	// inspected, never consumed, so interleaved flag parsing is unaffected.
	// In quiet mode no banner is printed at all (scripts stay parseable).
	if module, ok := commandModules[cmd]; ok && !quietRequested(rest) {
		// `trend` emits strictly parsed tables/CSV on stdout; write its
		// branding to stderr so stdout stays byte-for-byte pipeable.
		brandingOut := stdout
		if cmd == "trend" || machineReadableRequested(rest) {
			brandingOut = stderr
		}
		printCompact(brandingOut, module)
	}

	switch cmd {
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "lookalike":
		return cmdLookalike(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "report":
		return cmdReport(rest, stdout, stderr)
	case "leaks":
		return cmdLeaks(rest, stdout, stderr)
	case "email":
		return cmdEmail(rest, stdout, stderr)
	case "ui":
		return cmdUI(rest, stdout, stderr)
	case "history":
		return cmdHistory(rest, stdout, stderr)
	case "trend":
		return cmdTrend(rest, stdout, stderr)
	case "ipintel":
		return cmdIPIntel(rest, stdout, stderr)
	case "investigate":
		return cmdInvestigate(rest, stdout, stderr)
	case "timeline":
		return cmdTimeline(rest, stdout, stderr)
	case "evidence":
		return cmdEvidence(rest, stdout, stderr)
	case "sources":
		return cmdSources(rest, stdout, stderr)
	case "case":
		return cmdCase(rest, stdout, stderr)
	case "prioritize":
		return cmdPrioritize(rest, stdout, stderr)
	case "replay":
		return cmdReplay(rest, stdout, stderr)
	case "compare":
		return cmdCompare(rest, stdout, stderr)
	case "coverage":
		return cmdCoverage(rest, stdout, stderr)
	case "final-report":
		return cmdFinalReport(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "version", "-version", "--version":
		if !quietRequested(rest) {
			printBanner(stdout, "Version")
		}
		// Machine-readable identity block. The lowercase tool id and a
		// version string are kept for scripts/tests that grep this output.
		fmt.Fprintln(stdout, strings.ToLower(product.Name))
		fmt.Fprintf(stdout, "  version:  %s\n", product.Version)
		fmt.Fprintf(stdout, "  command:  version\n")
		fmt.Fprintf(stdout, "  author:   %s\n", product.Author)
		fmt.Fprintf(stdout, "  github:   %s\n", product.GitHub)
		fmt.Fprintf(stdout, "  website:  %s\n", product.Website)
		fmt.Fprintf(stdout, "%s\ngo %s, %s/%s\n", scan.ToolName(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help", "-help", "-q", "--quiet", "-v", "--verbose":
		// `help <command>` delegates to that command's own flag parser so the
		// user gets the command-specific flag list instead of global usage.
		if len(rest) > 0 && rest[0] != "help" && rest[0] != "-h" && rest[0] != "--help" {
			next := append([]string{rest[0], "--help"}, rest[1:]...)
			return Run(next, stdout, stderr)
		}
		if !quietRequested(rest) {
			printCompact(stdout, "Help")
			fmt.Fprintln(stdout)
		}
		fmt.Fprint(stdout, usageText)
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usageText)
	return 2
}

// common holds the flags every command accepts.
type common struct {
	quiet, verbose bool
	json           bool // global alias for --format json where supported
	cfgPath, out   string
	dnsServer      string
	workers        int
}

func newFS(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.BoolVar(&c.quiet, "quiet", false, "one-line result and errors only")
	fs.BoolVar(&c.quiet, "q", false, "shorthand for --quiet")
	fs.BoolVar(&c.verbose, "verbose", false, "show live detail")
	fs.BoolVar(&c.verbose, "v", false, "shorthand for --verbose")
	fs.BoolVar(&c.json, "json", false, "shorthand for --format json where supported")
	fs.StringVar(&c.cfgPath, "config", "", "config file")
	fs.StringVar(&c.out, "out", "", "reports directory")
	fs.StringVar(&c.dnsServer, "dns-server", "", "DNS resolver to use, e.g. 1.1.1.1")
	fs.IntVar(&c.workers, "workers", 0, "parallel workers")
}

// setup loads the config, applies flag overrides and creates the logger.
func (c *common) setup(stdout, stderr io.Writer) (config.Config, *logger.Logger, error) {
	cfg, _, err := config.Load(c.cfgPath)
	if err != nil {
		return cfg, nil, err
	}
	if c.out != "" {
		// An explicit --out is honoured, but a relative value must still be
		// anchored to the persistent data location, not the launch directory.
		out, err := config.AbsPath(c.out)
		if err != nil {
			return cfg, nil, err
		}
		cfg.ReportsDir = out
	}
	if c.dnsServer != "" {
		cfg.DNSServer = c.dnsServer
	}
	if c.workers > 0 {
		cfg.Workers = c.workers
	}
	cfg.Clamp()
	level := logger.Normal
	switch {
	case c.quiet && c.verbose:
		return cfg, nil, errors.New("--quiet and --verbose cannot be combined")
	case c.quiet:
		level = logger.Quiet
	case c.verbose:
		level = logger.Verbose
	}
	return cfg, logger.New(level, stdout, stderr), nil
}

// applyJSONAlias implements a global --json shorthand. For commands that
// expose a --format flag it is rewritten to --format=json unless an explicit
// format was supplied; other commands accept it as a harmless no-op flag.
func applyJSONAlias(fs *flag.FlagSet, args []string) []string {
	if fs.Lookup("format") == nil {
		return args
	}
	hasJSON, hasFormat := false, false
	for _, a := range args {
		if a == "--json" || a == "-json" {
			hasJSON = true
		}
		if a == "--format" || strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format=") {
			hasFormat = true
		}
	}
	if !hasJSON || hasFormat {
		return args
	}
	out := make([]string, 0, len(args)+1)
	for _, a := range args {
		if a == "--json" || a == "-json" {
			continue
		}
		out = append(out, a)
	}
	return append(out, "--format=json")
}

// parseInterleaved lets flags appear before or after positional arguments
// ("osintmap scan example.com --probe" and "osintmap scan --probe example.com").
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	args = applyJSONAlias(fs, args)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// parseOrExit parses flags; the bool says whether the command should continue.
func parseOrExit(fs *flag.FlagSet, args []string, wantPos int, usage string, stderr io.Writer) ([]string, int, bool) {
	pos, err := parseInterleaved(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, 0, false
		}
		return nil, 2, false
	}
	if len(pos) != wantPos {
		fmt.Fprintf(stderr, "usage: %s\n", usage)
		return nil, 2, false
	}
	return pos, 0, true
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// openStore returns the snapshot store, first upgrading data written by an
// older osintmap (Stages 1-5) in place; originals are backed up, never deleted.
func openStore(cfg config.Config, log *logger.Logger) (store.Store, error) {
	st := store.Store{Dir: cfg.DataDir}
	rep, err := st.Migrate()
	if err != nil {
		return st, fmt.Errorf("data directory: %w", err)
	}
	if rep.Upgraded > 0 {
		log.Infof("upgraded %d stored scan(s) to schema %d (originals saved in %s)", rep.Upgraded, rep.To, rep.Backup)
	}
	return st, nil
}
