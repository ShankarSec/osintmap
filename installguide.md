# OSINTMAP — Install Guide (RC1 source release)

This package is a **source release**. There is no installer and no bundled
prebuilt binary: you build one small static Go binary yourself.

## 1. Prerequisites

- Go 1.24 or newer (`go version`). Go 1.26.11 is verified; macOS requires 1.24+ so the linker emits the required LC_UUID load command.
- No third-party Go dependencies — `go.mod` contains only the module name and
  Go version, so the build works offline.
- A writable directory on your `PATH`. On this machine `~/.local/bin` already
  exists and is on `PATH`, so **no sudo is required**.

## 2. Build and install (recommended: user install)

Open a terminal in the extracted source directory:

```bash
cd ~/tools/osintmap/OSINTMAP_2.0_RC1_FINAL_SOURCE_RELEASE
go build -o ~/.local/bin/osintmap ./cmd/osintmap
```

Verify:

```bash
which osintmap                 # /home/kali/.local/bin/osintmap
osintmap version -q
osintmap --help | head
```

Expected: `OSINTMAP 1.0.0` (or the version stamped by the release tag) and the
command list. If `which` prints nothing, your shell has not picked up the new
binary — run `hash -r`, or open a new terminal.

### Optional: system-wide install (needs sudo)

```bash
cd ~/tools/osintmap/OSINTMAP_2.0_RC1_FINAL_SOURCE_RELEASE
go build -o /tmp/osintmap ./cmd/osintmap
sudo install -m 0755 /tmp/osintmap /usr/local/bin/osintmap
osintmap version -q
```

Do **not** run plain `go build` without `-o` inside this directory unless you
want a ~17 MB `osintmap` file in the source tree.

## 3. Build all platforms / release artifacts

```bash
make build          # ./osintmap
make verify         # tests + vet
make reachability   # lists library-only packages not in the shipped binary
make dist           # cross-compiled binaries under dist/ + SHA256SUMS.txt
```

## 4. Quick start

```bash
# Passive attack-surface report for a domain you are authorised to assess
osintmap scan example.com

# Email phishing analysis (offline, no network needed)
osintmap email testdata/emails/phish-paypal-2.eml

# Local loopback dashboard
osintmap ui
# then open http://127.0.0.1:8787

# Batch e-mail analysis
osintmap email ./testdata/emails --recursive --workers 8 --min-score 60

# See all commands and flags
osintmap help scan
osintmap help email
```

Reports are written under the configured reports directory. Relative paths are
anchored to your **home** directory, not the launch folder: by default
`~/reports/<domain>/<timestamp>/`. The command prints the resolved absolute
path when it finishes.

## 5. Configuration

```bash
osintmap init                       # writes ./osintmap.json (refuses to overwrite)
osintmap init --config ~/.config/osintmap/osintmap.json
```

Useful keys: `data_dir`, `reports_dir`, `sources`, `dns_server`, `workers`,
`ui_port`, `ui_role` (`Admin`, `Analyst`, `Investigator`, `Viewer`),
`leak_providers`, `leaks_file`, `protected_domains`, `brand_profiles`.
The full table is in `README.md`; a complete example is `osintmap.example.json`.

Passive by default: no packets reach the target unless you explicitly add
`--probe`. Only scan targets you own or are authorised to assess.

## 6. Update / uninstall

```bash
# Update: rebuild over the same path
cd ~/tools/osintmap/OSINTMAP_2.0_RC1_FINAL_SOURCE_RELEASE
go build -o ~/.local/bin/osintmap ./cmd/osintmap
hash -r

# Uninstall (user install)
rm ~/.local/bin/osintmap

# Uninstall (system install)
sudo rm /usr/local/bin/osintmap
```

Your scan data is **not** removed by uninstalling; it stays in `~/data` and
`~/reports` (or whatever your config sets).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `osintmap: command not found` | The binary was removed or is not on `PATH`. Re-run step 2, then `hash -r` or open a new terminal. Check `echo $PATH` includes `~/.local/bin`. |
| `Permission denied` installing to `/usr/local/bin` | Expected as a normal user. Use the `~/.local/bin` method in step 2, or `sudo install` as shown above. |
| `go: command not found` | Install Go 1.22+ (`/usr/local/go/bin` should be on `PATH`). |
| `cat: installguide.md: No such file or directory` | You are in the wrong folder. `cd ~/tools/osintmap/OSINTMAP_2.0_RC1_FINAL_SOURCE_RELEASE` first. |
| Reports not where you expected | Relative `--out` / `reports_dir` values resolve under your home directory. Run `osintmap scan <domain>` and read the printed absolute path. |
| Dashboard will not start | Only `127.0.0.1` is bound. Try `osintmap ui --port 8788` if the port is in use. |

## 8. Verify the source package

```bash
sha256sum -c SHA256SUMS.txt     # all entries OK
unzip -t ../OSINTMAP_2.0_RC1_FINAL_SOURCE_RELEASE.zip   # no errors
```

Notes on the current RC1 state are in `KNOWN_ISSUES.md` (under `docs/v2/`).
Five environmental validation gates remain open; do not relabel this build as
final production until they are closed.
