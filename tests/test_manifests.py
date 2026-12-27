from pathlib import Path
import unittest

from scripts.validate_manifests import validate_repo


class ManifestPolicyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(".")

    def test_full_repo_passes_policy_validation(self):
        self.assertEqual(validate_repo(self.root), [])

    def test_namespace_sets_restricted_pss(self):
        ns = (self.root / "base/namespace.yaml").read_text(encoding="utf-8")
        self.assertIn("pod-security.kubernetes.io/enforce: restricted", ns)
        self.assertIn("pod-security.kubernetes.io/audit: restricted", ns)
        self.assertIn("pod-security.kubernetes.io/warn: restricted", ns)

    def test_deployment_hardening_fields_present(self):
        dep = (self.root / "base/deployment.yaml").read_text(encoding="utf-8")
        for key in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "- ALL"):
            self.assertIn(key, dep)

    def test_deployment_uses_pinned_example_tag(self):
        dep = (self.root / "base/deployment.yaml").read_text(encoding="utf-8")
        self.assertIn("registry.example.invalid/sample-api:1.0.0", dep)
        self.assertNotIn(":latest", dep)

    def test_networkpolicy_defaults_to_deny_all(self):
        np = (self.root / "base/networkpolicy.yaml").read_text(encoding="utf-8")
        self.assertIn("name: default-deny-all", np)
        self.assertIn("podSelector: {}", np)

    def test_pdb_present(self):
        pdb = (self.root / "base/pdb.yaml").read_text(encoding="utf-8")
        self.assertIn("kind: PodDisruptionBudget", pdb)
        self.assertIn("minAvailable: 1", pdb)

    def test_overlays_reference_base_and_pin_tags(self):
        for env, tag in (("staging", "1.0.0-rc1"), ("production", "1.0.0")):
            text = (self.root / f"overlays/{env}/kustomization.yaml").read_text(encoding="utf-8")
            self.assertIn("../../base", text)
            self.assertIn(f"newTag: {tag}", text)

    def test_applicationset_has_staging_and_production(self):
        text = (self.root / "argocd/applicationset.yaml").read_text(encoding="utf-8")
        self.assertIn("overlays/staging", text)
        self.assertIn("overlays/production", text)
        self.assertIn("selfHeal: true", text)

    def test_gitlab_policy_template_blocks_high_critical(self):
        text = (self.root / "ci-templates/gitlab-security-policy.yml").read_text(encoding="utf-8")
        self.assertIn("allow_failure: false", text)
        self.assertIn("HIGH,CRITICAL", text)
        self.assertIn("skip ci", text)

    def test_externalsecret_replaces_plaintext_secret(self):
        es = (self.root / "base/externalsecret.yaml").read_text(encoding="utf-8")
        self.assertIn("kind: ExternalSecret", es)
        self.assertFalse((self.root / "base/secret.yaml").exists())

    def test_validator_catches_insecure_placeholder(self):
        import tempfile
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            copy_root = Path(tmp) / "repo"
            shutil.copytree(self.root / "base", copy_root / "base")
            shutil.copytree(self.root / "ci-templates", copy_root / "ci-templates")
            dep = copy_root / "base/deployment.yaml"
            dep.write_text(dep.read_text(encoding="utf-8").replace("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false"), encoding="utf-8")
            errs = validate_repo(copy_root)
            self.assertTrue(any("readOnlyRootFilesystem: true" in e for e in errs))

    def test_no_real_secrets_in_yaml(self):
        for p in list(self.root.rglob("*.yaml")) + list(self.root.rglob("*.yml")):
            t = p.read_text(encoding="utf-8")
            self.assertNotIn("BEGIN PRIVATE KEY", t)
            self.assertNotIn("ghp_", t)


if __name__ == "__main__":
    unittest.main()
