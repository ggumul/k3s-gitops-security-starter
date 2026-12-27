"""Zero-dependency policy validator for the K3s GitOps security starter."""

from __future__ import annotations

from pathlib import Path
import re
import sys

FORBIDDEN_TEXT_PATTERNS = [
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"password:\s*['\"]?[^\s'\"]{6,}", re.I),
]


def validate_repo(root: Path) -> list[str]:
    errors: list[str] = []

    ns = (root / "base/namespace.yaml").read_text(encoding="utf-8")
    if "pod-security.kubernetes.io/enforce: restricted" not in ns:
        errors.append("base/namespace.yaml missing pod-security restricted enforce label")

    dep = (root / "base/deployment.yaml").read_text(encoding="utf-8")
    for required in (
        "automountServiceAccountToken: false",
        "runAsNonRoot: true",
        "type: RuntimeDefault",
        "allowPrivilegeEscalation: false",
        "readOnlyRootFilesystem: true",
        "- ALL",
        "readinessProbe:",
        "livenessProbe:",
        "limits:",
        "requests:",
    ):
        if required not in dep:
            errors.append(f"base/deployment.yaml missing security baseline: {required}")

    np = (root / "base/networkpolicy.yaml").read_text(encoding="utf-8")
    for required in ("name: default-deny-all", "podSelector: {}", "- Ingress", "- Egress"):
        if required not in np:
            errors.append(f"base/networkpolicy.yaml missing policy clause: {required}")

    es = (root / "base/externalsecret.yaml").read_text(encoding="utf-8")
    if "kind: ExternalSecret" not in es or "secretStoreRef:" not in es:
        errors.append("base/externalsecret.yaml missing ExternalSecret spec")

    policy = (root / "ci-templates/gitlab-security-policy.yml").read_text(encoding="utf-8")
    if "allow_failure: false" not in policy or "HIGH,CRITICAL" not in policy:
        errors.append("ci-templates/gitlab-security-policy.yml must enforce HIGH,CRITICAL with allow_failure: false")

    for yaml_path in sorted(root.rglob("*.yaml")) + sorted(root.rglob("*.yml")):
        text = yaml_path.read_text(encoding="utf-8")
        if ":latest" in text and "enforce-version: latest" not in text:
            errors.append(f"{yaml_path.relative_to(root)} must not pin container image to :latest")
        for pat in FORBIDDEN_TEXT_PATTERNS:
            if pat.search(text):
                errors.append(f"{yaml_path.relative_to(root)} matched forbidden secret pattern {pat.pattern}")

    return errors


def main() -> int:
    errors = validate_repo(Path("."))
    if errors:
        for err in errors:
            sys.stderr.write(f"ERROR: {err}\n")
        return 1
    sys.stdout.write("All K3s GitOps security starter policy checks passed.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
