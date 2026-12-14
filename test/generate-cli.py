"""Regenerate reference tables directly from the two Cobra command trees."""
from pathlib import Path
import subprocess
import sys

text = """# CLI Reference

Run `cell` without a subcommand to start a manifest. SIGINT and SIGTERM stop the cell.
SIGHUP applies supported manifest edits then refreshes file-backed listener certificates.
See [lifecycle and rotation](../operations/lifecycle.md) for restart-only fields.

## Common workflows

```sh
cell plan -c proposed.yaml --against running.yaml --state-dir ./state
cell doctor -c proposed.yaml --offline --json --secrets-dir ./secrets --state-dir ./state
cell state export -c cell.yaml --state-dir ./state > changes.json
cell state import -c cell.yaml --state-dir ./new-state --input changes.json
cell state promote -c cell.yaml --state-dir ./state --route photos > proposed.yaml
```

Plan compares files using the same saved overrides. It does not query a running process.
The file deadline may be superseded by a deployment override. Doctor checks local references
and the first PEM certificate in each certificate input. Without `--offline` it also runs
network checks. Without a manifest, an explicit secrets directory or
`CREDENTIALS_DIRECTORY`, the directory check is skipped. For the shared `/run/secrets`
mount, Doctor checks directory availability and referenced files. Other credential
directories must be private. Review the output before sharing names and paths.

State import previews the merged routes. Add `--apply` on a stopped cell with an empty UI
store. The bundle contains route definitions and overrides only. Promotion emits YAML without
modifying state. To activate it, stop the cell, back up the UI file, remove promoted changes
from the bundle and import the remaining changes into an empty store. Check the plan before
restarting. Preserve the existing identity and deadline directory.

Edge exports are sketches for HTTP listeners with explicit hostnames. Supply transport and
authentication settings separately. See [reverse proxy integration](../deploy/reverse-proxies.md).
For Kubernetes renewal and offline deadlines see [the deployment guide](../deploy/kubernetes.md).

<!-- Generated with python3 test/generate-cli.py build/cell build/warden -->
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
Path('docs/getting-started/cli.md').write_text(text)
