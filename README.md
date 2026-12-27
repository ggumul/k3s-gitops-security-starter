# k3s-gitops-security-starter

[![CI](https://github.com/ggumul/k3s-gitops-security-starter/actions/workflows/ci.yml/badge.svg)](https://github.com/ggumul/k3s-gitops-security-starter/actions/workflows/ci.yml)
![Kustomize](https://img.shields.io/badge/kustomize-base%20%2B%20overlays-38bdf8)
![PSS Restricted](https://img.shields.io/badge/Pod%20Security-restricted-10b981)

Sanitized K3s and Argo CD GitOps Kustomize starter with a practical security baseline. All hosts, registry paths, and CIDR blocks use safe placeholders (`*.example.invalid`, `10.0.0.0/24`).

Infrastructure case study: **[https://ggumul.com/en/work/k3s-gitops](https://ggumul.com/en/work/k3s-gitops)**

![K3s GitOps Security Flow](./assets/architecture.svg)

## Included Baseline

- **Pod Security Admission (`restricted`)**: enforced, audited, and warned at the namespace level
- **Hardened Deployment**: `automountServiceAccountToken: false`, `runAsNonRoot: true`, `seccompProfile: RuntimeDefault`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, resource requests/limits, readiness/liveness probes, writable `/tmp` `emptyDir`
- **Default-Deny `NetworkPolicy`**: blocks all ingress/egress by default, allowing only ingress-nginx on port `8080`, DNS (`53`), and PostgreSQL (`5432`)
- **Secrets via `ExternalSecret`**: no plaintext Kubernetes `Secret` manifests in Git
- **Multi-Environment Overlays & Argo CD `ApplicationSet`**: `staging` and `production` image tag pins with `prune` and `selfHeal`
- **CI Security Gate Template**: blocks `HIGH,CRITICAL` CVEs (`allow_failure: false`) and checks `[skip ci]` attempts

## Layout

```text
base/                                   # Hardened Kustomize base manifests
overlays/staging/                       # Staging replica & tag overlay
overlays/production/                    # Production replica & tag overlay
argocd/applicationset.yaml              # Multi-environment ApplicationSet
ci-templates/gitlab-security-policy.yml # Central CVE & bypass gate template
scripts/validate_manifests.py           # Zero-dependency manifest policy checker
tests/test_manifests.py                 # Automated policy regression tests
```

## Validate Locally

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_manifests.py
```

## Related

- Full case study: https://ggumul.com/en/work/k3s-gitops
- Engineering portfolio: https://ggumul.com/en/work
