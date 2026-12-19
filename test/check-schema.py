"""Run identical file fixtures through Cell and the two published structural schemas."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

crd = yaml.safe_load(Path("deploy/kubernetes/crd/alcatraz.kclj.io_cells.yaml").read_text())
schemas = [
    json.loads(Path("schema/cell.v1alpha1.json").read_text()),
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"],
]
for schema in schemas:
    Draft202012Validator.check_schema(schema)


def check(manifest, valid=True):
    with tempfile.NamedTemporaryFile("w") as f:
        json.dump(manifest, f)
        f.flush()
        result = subprocess.run([sys.argv[1], "validate", "-c", f.name], capture_output=True)
        assert (result.returncode == 0) == valid, result.stderr
    for schema in schemas:
        errors = list(Draft202012Validator(schema).iter_errors(manifest))
        assert (not errors) == valid, errors


for path in Path("examples").glob("*.yaml"):
    check(yaml.safe_load(path.read_text()))

fixture = yaml.safe_load(Path("examples/quickstart.yaml").read_text())
spec = fixture["spec"]
spec["ui"] = {"mode": "off"}
spec["sources"]["crowdsec"] = {"enabled": False}
listener = spec["routes"][0]["listen"]
listener.update(protocol="https", tls={
    "certRef": {"name": "cert"}, "keyRef": {"name": "key"},
    "acme": {"enabled": False},
})
check(fixture)
listener["port"] = 65536
check(fixture, valid=False)

fixture = yaml.safe_load(Path("examples/quickstart.yaml").read_text())
spec = fixture["spec"]
client = {
    "issuer": "https://issuer.example.com",
    "clientID": "app",
    "clientSecretRef": {"name": "client"},
    "cookieSecretRef": {"name": "cookie"},
    "redirectURL": "https://app.example.com/callback",
}
spec["oidcClients"] = {"corp": client}
auth = spec["routes"][0]["auth"]["inbound"]
auth.update(mode="oidc", oidc=client.copy())
check(fixture)
auth["oidc"] = {"clientRef": "corp"}
check(fixture)
for invalid in [{}, {"issuer": client["issuer"]}, {"clientRef": "corp", **client},
                {"clientRef": "corp", "cookieSecretRef": {"name": "other"}}]:
    auth["oidc"] = invalid
    check(fixture, valid=False)
