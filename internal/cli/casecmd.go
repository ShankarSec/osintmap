package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	cases "osintmap/internal/cases"
)

func caseStoreFor(dataDir string) cases.Store {
	// Case data lives under the configured data directory so it inherits the
	// same private permissions and is easy to back up with snapshots.
	return cases.Store{Dir: filepath.Join(dataDir, "cases")}
}

const caseUsage = `osintmap case create <name> [--description TEXT] [--target kind:value] [--tag TAG]
osintmap case list [--format txt|json]
osintmap case show <case-id> [--format txt|json]
osintmap case note <case-id> <text> [--type TYPE] [--author NAME]
osintmap case report <case-id> [--format txt|json]
osintmap case export <case-id> <file>
osintmap case import <file>
osintmap case verify <case-id>
osintmap case close <case-id>
osintmap case archive <case-id>`

// cmdCase is the Phase 8 command group. All operations are local/offline.
func cmdCase(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage:", caseUsage)
		return 2
	}
	sub := args[0]
	rest := args[1:]
	fs := newFS("case "+sub, stderr)
	var c common
	c.bind(fs)
	format := fs.String("format", "txt", "txt | json")
	description := fs.String("description", "", "case description")
	target := fs.String("target", "", "target in kind:value form (repeatable via comma)")
	tag := fs.String("tag", "", "comma-separated tags")
	noteType := fs.String("type", string(cases.NoteGeneral), "observation|unresolved-question|hypothesis|confirmed-finding|follow-up-task|general")
	author := fs.String("author", "", "analyst name for the note")
	force := fs.Bool("force", false, "confirm destructive operations (close, archive)")

	want := 0
	switch sub {
	case "create", "show", "report", "export", "import", "verify", "close", "archive":
		want = 1
		if sub == "export" {
			want = 2
		}
	case "note":
		want = 2
	case "list":
		want = 0
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, caseUsage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown case subcommand %q\n%s\n", sub, caseUsage)
		return 2
	}
	pos, code, ok := parseOrExit(fs, rest, want, "osintmap case "+sub+" ...", stderr)
	if !ok {
		return code
	}
	if (sub == "list" || sub == "show" || sub == "report") && !checkFormat(*format, stderr) {
		return 2
	}
	cfg, log, err := c.setup(stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	store := caseStoreFor(cfg.DataDir)

	switch sub {
	case "create":
		now := time.Now().UTC()
		cse, err := cases.NewCase(pos[0], *description, now)
		if err != nil {
			log.Errorf("%v", err)
			return 2
		}
		for _, t := range splitCSV(*target) {
			parts := strings.SplitN(t, ":", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				log.Errorf("invalid --target %q (use kind:value)", t)
				return 2
			}
			cse.Targets = append(cse.Targets, cases.Target{Kind: parts[0], Value: parts[1]})
		}
		cse.Tags = splitCSV(*tag)
		created, err := store.Create(cse)
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("created case %s (%s)", created.Name, created.ID)
		return 0

	case "list":
		list, problems, err := store.List()
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		for _, p := range problems {
			fmt.Fprintf(stderr, "warning: %s\n", p)
		}
		if *format == "json" {
			b, _ := json.MarshalIndent(list, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return 0
		}
		log.Resultf("%d case(s) in %s", len(list), store.Dir)
		for _, cse := range list {
			fmt.Fprintf(stdout, "  %s  %-11s %s\n", cse.ID, cse.Status, cse.Name)
		}
		return 0

	case "show":
		cse, err := store.Open(pos[0])
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		if *format == "json" {
			b, _ := json.MarshalIndent(cse, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return 0
		}
		r := cases.BuildReport(cse, mustManifest(store, cse.ID))
		fmt.Fprint(stdout, cases.RenderTXT(r))
		return 0

	case "note":
		n, err := store.AddNote(pos[0], cases.Note{Type: cases.NoteType(*noteType),
			Text: pos[1], Author: *author})
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("added note %s (%s) to case %s", n.ID, n.Type, pos[0])
		return 0

	case "report":
		cse, err := store.Open(pos[0])
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		man, err := loadManifest(store, cse.ID)
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		r := cases.BuildReport(cse, man)
		if *format == "json" {
			b, err := r.JSON()
			if err != nil {
				log.Errorf("%v", err)
				return 1
			}
			fmt.Fprintln(stdout, string(b))
			return 0
		}
		fmt.Fprint(stdout, cases.RenderTXT(r))
		return 0

	case "export":
		if err := store.Export(pos[0], pos[1]); err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("exported case %s to %s", pos[0], pos[1])
		return 0

	case "import":
		cse, err := store.Import(pos[0])
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("imported case %s (%s)", cse.Name, cse.ID)
		return 0

	case "verify":
		res, err := store.Verify(pos[0])
		if err != nil {
			log.Errorf("%v", err)
			return 1
		}
		if !res.OK {
			log.Errorf("case %s FAILED integrity verification: %s", pos[0], strings.Join(res.Problems, "; "))
			return 1
		}
		log.Resultf("case %s verified (hash match)", pos[0])
		return 0

	case "close":
		if !*force {
			fmt.Fprintln(stderr, "error: closing a case is destructive; re-run with --force to confirm")
			return 2
		}
		if err := store.Close(pos[0]); err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("case %s closed", pos[0])
		return 0

	case "archive":
		if !*force {
			fmt.Fprintln(stderr, "error: archiving a case is destructive; re-run with --force to confirm")
			return 2
		}
		if err := store.Archive(pos[0]); err != nil {
			log.Errorf("%v", err)
			return 1
		}
		log.Resultf("case %s archived", pos[0])
		return 0
	}
	return 0
}

func mustManifest(store cases.Store, id string) cases.Manifest {
	m, err := loadManifest(store, id)
	if err != nil {
		return cases.Manifest{}
	}
	return m
}

// loadManifest reads the manifest JSON directly; it is exported as part of a
// case folder and is not otherwise exposed by the cases package.
func loadManifest(store cases.Store, id string) (cases.Manifest, error) {
	var m cases.Manifest
	path := filepath.Join(store.Dir, id, "manifest.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	return m, nil
}
