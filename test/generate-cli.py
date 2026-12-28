"""Regenerate reference tables directly from the unified alcatraz Cobra command tree."""
from pathlib import Path
import subprocess
import sys

text = """# CLI Reference

Release binaries and container images ship the single unified **`alcatraz`** binary with `cell`,
`warden`, and `version` subcommands. Standalone `cell` (`./cmd/cell`) and `warden` (`./cmd/warden`)
binaries remain available from source and Nix builds and expose the same respective command trees.

Run `alcatraz cell` without a subcommand to start a manifest. `SIGINT` and `SIGTERM` stop the
cell; `SIGHUP` applies supported manifest edits and then refreshes file-backed listener
certificates. See [Lifecycle and State](../operations/lifecycle.md) for restart-only fields.

## Common workflows

```sh
alcatraz cell plan -c proposed.yaml --against running.yaml --state-dir ./state
alcatraz cell doctor -c proposed.yaml --offline --json --secrets-dir ./secrets --state-dir ./state
alcatraz cell state export -c cell.yaml --state-dir ./state > changes.json
alcatraz cell state import -c cell.yaml --state-dir ./new-state --input changes.json
alcatraz cell state promote -c cell.yaml --state-dir ./state --route photos > proposed.yaml
```

- **`alcatraz cell plan`:** compares two manifest files with the same saved UI overrides without
  querying a running process. A deployment override may supersede the file deadline.
- **`alcatraz cell doctor`:** validates local references and the first PEM certificate in each
  certificate input (plus network checks when `--offline` is omitted). Without a manifest, an
  explicit secrets directory, or `CREDENTIALS_DIRECTORY`, the directory check is skipped. For the
  shared `/run/secrets` mount, `doctor` checks directory availability and referenced files; other
  credential directories must be private. Review output before sharing secret names and paths.
- **`alcatraz cell state import`:** previews merged routes. Pass `--apply` on a stopped cell with
  an empty UI store. The bundle carries route definitions and overrides only.
- **`alcatraz cell state promote`:** emits YAML without modifying state. To activate it, stop the
  cell, back up `ui-state.json`, remove promoted entries from the bundle, and import the remaining
  changes into an empty store. Check `alcatraz cell plan` before restarting, and preserve the
  existing identity and deadline directory.
- **Edge and Kubernetes guides:** edge exports are sketches for HTTP listeners with explicit
  hostnames; supply transport and authentication settings separately. See
  [Reverse Proxies](../deploy/reverse-proxies.md) and [Kubernetes](../deploy/kubernetes.md) for
  renewal and offline deadline workflows.

<!-- Generated with python3 test/generate-cli.py build/alcatraz -->
"""
for exe in sys.argv[1:]:
    def render(args, depth):
        global text
        help_text = subprocess.check_output([exe, *args, '--help'], text=True)
        name = ' '.join([Path(exe).name, *args])
        text += '\n' + '#' * depth + ' `' + name + '`\n\n```text\n' + help_text.rstrip() + '\n```\n'
        if 'Available Commands:' in help_text:
            for row in help_text.split('Available Commands:')[1].strip().split('\n\n')[0].splitlines():
                cmd = row.split()[0]
                if cmd not in ('help', 'completion'):
                    render(args + [cmd], depth + 1)

    render([], 2)
Path('docs/reference/cli.md').write_text(text)
