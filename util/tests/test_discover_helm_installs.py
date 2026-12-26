import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "discover_helm_installs", Path(__file__).resolve().parents[1] / "discover-helm-installs.py"
)
discover = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = discover
spec.loader.exec_module(discover)

RELEASES = "https://github.com/acme/widget/releases"
OPERATOR = b"""
apiVersion: v1
kind: Namespace
metadata: {name: widget}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: widgets.acme.io}
spec: {group: acme.io}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: widget-operator, namespace: widget}
"""
RESOURCE = b"""
apiVersion: acme.io/v1
kind: Widget
metadata: {name: widget, namespace: widget}
"""
PLAIN = b"""
apiVersion: apps/v1
kind: Deployment
metadata: {name: widget, namespace: widget}
"""
NO_NAMESPACE = b"""
apiVersion: apps/v1
kind: Deployment
metadata: {name: widget}
"""
NEEDS_PROMETHEUS = PLAIN + b"""---
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata: {name: widget}
"""


def commands(*raws, gap=2):
    parsed = [discover.parse_kubectl(raw, "README.md", 10 + gap * i) for i, raw in enumerate(raws)]
    return [m for m in parsed if m]


def build(raws, bodies, pin=False):
    with patch.object(discover, "http_get", side_effect=lambda url, timeout=30: bodies.get(url)), \
            patch.object(discover, "latest_release", return_value="v1.2.3"):
        return discover.build_manifests(commands(*raws), pin)


class ParseKubectlTest(unittest.TestCase):
    def test_manifest_by_url(self):
        m = discover.parse_kubectl(
            f'kubectl apply --filename "{RELEASES}/download/${{VERSION}}/release.yaml" --server-side -n Widget', "README.md", 5)
        self.assertEqual((m.verb, m.args, m.namespace, m.server_side, m.problems),
                         ("apply", [f"{RELEASES}/download/${{VERSION}}/release.yaml"], "widget", True, []))

    def test_commands_that_install_nothing_by_url_are_left_out(self):
        for raw in (
            "kubectl create namespace widget",
            "kubectl apply -f deploy.yaml",
            "kubectl apply -k ./overlays/dev",
            "kubectl apply --dry-run=client -f https://acme.io/widget.yaml",
            'kubectl apply -f "https://acme.io/nightly-$(curl -s https://acme.io/latest.txt).yaml"',
            "kubectl wait pod --all --for=jsonpath='{.status.phase}'=Running",
        ):
            with self.subTest(raw=raw):
                self.assertIsNone(discover.parse_kubectl(raw, "README.md", 1))

    def test_what_cannot_be_rebuilt_is_a_problem(self):
        for raw, problem in (
            ("kubectl apply -k https://github.com/acme/widget//deploy?ref=main", "kustomize (-k) is not supported"),
            ("kubectl apply -f https://acme.io/widget.yaml -n ${NAMESPACE}", "placeholder namespace"),
            ("kubectl apply -f https://acme.io/widget.yaml -f values.yaml", "needs a local file (-f)"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(discover.parse_kubectl(raw, "README.md", 1).problems, [problem])

    def test_wait_with_the_namespace_before_the_verb(self):
        m = discover.parse_kubectl("kubectl -n widget wait widget main --for condition=Available", "README.md", 1)
        self.assertEqual((m.verb, m.args, m.namespace), ("wait", ["widget", "main", "--for=condition=Available"], "widget"))


class ManifestCandidatesTest(unittest.TestCase):
    ENTRY = {"owner": "acme", "repo": "widget", "name": "Widget"}

    def test_close_commands_are_one_install_and_foreign_manifests_are_not_relevant(self):
        manifests = commands(
            f"kubectl apply -f {RELEASES}/download/v1/operator.yaml",
            f"kubectl apply -f {RELEASES}/download/v1/resource.yaml",
            "kubectl wait widget main --for=condition=Available",
        ) + [discover.parse_kubectl(
            "kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1/cert-manager.yaml",
            "README.md", 60)]
        candidates = discover.manifest_candidates(self.ENTRY, manifests, "acme/widget")
        self.assertEqual([(relevant, [m.verb for m in group]) for _, relevant, group in candidates],
                         [(True, ["apply", "apply", "wait"]), (False, ["apply"])])


class BuildManifestsTest(unittest.TestCase):
    def test_operator_then_its_resource(self):
        namespaces, install, urls, releases, problems = build(
            [f"kubectl apply --server-side -f {RELEASES}/download/${{RELEASE}}/operator.yaml",
             f"kubectl apply -f {RELEASES}/download/${{RELEASE}}/resource.yaml",
             "kubectl -n widget wait widget widget --for condition=Available"],
            {f"{RELEASES}/download/v1.2.3/operator.yaml": OPERATOR, f"{RELEASES}/download/v1.2.3/resource.yaml": RESOURCE})
        self.assertEqual(problems, [])
        self.assertEqual((namespaces, releases), ("widget", ["v1.2.3"]))
        self.assertEqual(install.splitlines(), [
            f"kubectl apply --server-side -f {RELEASES}/download/v1.2.3/operator.yaml",
            "kubectl wait --for=condition=Established crd --all --timeout=2m",
            f"kubectl apply -f {RELEASES}/download/v1.2.3/resource.yaml",
            "kubectl wait widget widget --for=condition=Available --namespace widget --timeout=10m",
        ])

    def test_version_variable_after_a_v(self):
        *_, urls, _, problems = build([f"kubectl apply -f {RELEASES}/download/v${{REL}}/widget.yaml"],
                                      {f"{RELEASES}/download/v1.2.3/widget.yaml": PLAIN})
        self.assertEqual((urls, problems), ([f"{RELEASES}/download/v1.2.3/widget.yaml"], []))

    def test_latest_and_branch_are_pinned_only_on_request(self):
        latest = f"{RELEASES}/latest/download/widget.yaml"
        branch = "https://raw.githubusercontent.com/acme/widget/main/deploy/widget.yaml"
        pinned = {f"{RELEASES}/download/v1.2.3/widget.yaml": PLAIN,
                  "https://raw.githubusercontent.com/acme/widget/v1.2.3/deploy/widget.yaml": PLAIN}
        for documented, expected in zip((latest, branch), pinned):
            with self.subTest(url=documented):
                *_, urls, releases, _ = build([f"kubectl apply -f {documented}"], {documented: PLAIN, **pinned})
                self.assertEqual((urls, releases), ([documented], []))
                *_, urls, releases, _ = build([f"kubectl apply -f {documented}"], pinned, pin=True)
                self.assertEqual((urls, releases), ([expected], ["v1.2.3"]))

    def test_namespaces_the_install_needs_are_created_and_scanned(self):
        url = "https://acme.io/widget.yaml"
        for raw, body, expected in (
            (f"kubectl apply -n widget -f {url}", NO_NAMESPACE, f"kubectl apply -f {url} --namespace widget"),
            (f"kubectl apply -f {url}", PLAIN, f"kubectl apply -f {url}"),
        ):
            with self.subTest(raw=raw):
                namespaces, install, _, _, problems = build([raw], {url: body})
                self.assertEqual((namespaces, problems), ("widget", []))
                self.assertEqual(install.splitlines(), ["kubectl create namespace widget", expected])

    def test_manifests_that_cannot_install_as_they_are(self):
        url = "https://acme.io/widget.yaml"
        sample = "https://acme.io/examples/widget.yaml"
        for documented, body, expected in (
            (url, NEEDS_PROMETHEUS, "uses resources of monitoring.coreos.com whose CRDs these manifests do not install"),
            (url, RESOURCE, "uses resources of acme.io whose CRDs these manifests do not install"),
            (url, b"apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: widget}\n",
             "the manifests have no Deployment, StatefulSet or DaemonSet"),
            (url, b"<html>not found</html>", f"{url} could not be fetched or is not a Kubernetes manifest"),
            (url, None, f"{url} could not be fetched or is not a Kubernetes manifest"),
            (url, NO_NAMESPACE, "workloads in the default namespace: a sample rather than an install?"),
            (sample, PLAIN, "the manifest URL reads like a sample, a test or a tutorial"),
            (url, PLAIN.replace(b"namespace: widget", b"namespace: 'a; b'"), "namespace 'a; b' in the manifest is not a valid name"),
        ):
            with self.subTest(expected=expected):
                *_, problems = build([f"kubectl apply -f {documented}"], {documented: body})
                self.assertEqual(problems, [expected])


if __name__ == "__main__":
    unittest.main()
