#!/usr/bin/env python3
"""Cases for the results section run_rp.py writes.

The page's results section is what the runner renders from results.json,
the provenance paragraph included, so a fresh run rewrites the statement of
which run and which tree the verdicts come from. Standard library only:

    python3 -I scripts/conformance/run_rp_tests.py
"""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import run_rp  # noqa: E402

START, END = "<!-- results:start -->", "<!-- results:end -->"


def results():
    with open(os.path.join(HERE, "results.json")) as f:
        return json.load(f)


def section(text):
    return text.split(START, 1)[1].split(END, 1)[0]


class Section(unittest.TestCase):
    def test_the_page_holds_what_the_runner_writes_from_the_results(self):
        with open(os.path.join(ROOT, "docs", "factors", "conformance.md")) as f:
            page = f.read()
        self.assertEqual(section(page), "\n" + run_rp.render_markdown(results()) + "\n")

    def test_the_provenance_opens_the_section(self):
        rendered = run_rp.render_markdown(results())
        first = rendered.split("\n", 1)[0]
        plan = results()["plans"][0]
        self.assertTrue(first.startswith("**The verdicts below are from a run of %s, against %s.**"
                                         % (plan["date"][:10], plan["against"])), first)

    def test_a_fresh_run_leaves_no_statement_of_the_earlier_one(self):
        fresh = copy.deepcopy(results())
        for plan in fresh["plans"]:
            plan["date"] = "2027-01-02 03:04"
            plan["against"] = "axess 0.21.0 at commit 0123456789ab"
            if plan.get("signing_key"):
                plan["signing_key"] = "a P-256 key (ES256)"
        rendered = run_rp.render_markdown(fresh)
        self.assertTrue(rendered.startswith("**The verdicts below are from a run of 2027-01-02, against "
                                            "axess 0.21.0 at commit 0123456789ab.**"), rendered[:200])
        for plan in results()["plans"]:
            self.assertNotIn(plan["date"][:10], rendered)
            self.assertNotIn(plan["against"], rendered)
        self.assertIn("The client assertions were signed with a P-256 key (ES256).", rendered)

    def test_plans_of_more_than_one_run_say_so_and_name_each(self):
        mixed = copy.deepcopy(results())
        mixed["plans"][0]["date"] = "2027-01-02 03:04"
        mixed["plans"][0]["against"] = "axess 0.21.0 at commit 0123456789ab"
        rendered = run_rp.render_markdown(mixed)
        self.assertTrue(rendered.startswith("**The verdicts below come from more than one run"), rendered[:200])
        self.assertIn("Run 2027-01-02 03:04 (UTC), against axess 0.21.0 at commit 0123456789ab.", rendered)
        kept = results()["plans"][3]
        self.assertIn("Run %s (UTC), against %s." % (kept["date"], kept["against"]), rendered)

    def test_the_recorded_results_are_the_expected_ones(self):
        plans = {p["key"]: p for p in run_rp.PLANS}
        for ran in results()["plans"]:
            for record in ran["modules"]:
                self.assertEqual(run_rp.surprises(plans[ran["key"]], record), [], record["module"])


class Surprises(unittest.TestCase):
    PLAN = {"key": "basic"}

    def record(self, module, result, note):
        return {"module": module, "result": result, "client_note": note}

    def test_a_passed_login_that_signed_nobody_in_is_wrong(self):
        found = run_rp.surprises(self.PLAN, self.record(
            "oidcc-client-test", "PASSED", "login ended with HTTP 403 (not signed in)"))
        self.assertEqual(found, ["login ended with HTTP 403 (not signed in), where the login must complete"])

    def test_a_login_that_had_to_be_refused_is_wrong_when_it_completes(self):
        found = run_rp.surprises(self.PLAN, self.record(
            "oidcc-client-test-invalid-aud", "PASSED", "login ended with HTTP 200 (signed in)"))
        self.assertEqual(found, ["login ended with HTTP 200 (signed in), where the login must be refused"])

    def test_a_module_left_waiting_is_wrong(self):
        record = {"module": "oidcc-client-test-rp-init-logout", "result": None, "status": "WAITING",
                  "client_note": "login ended with HTTP 200 (signed in); logout ended with HTTP 403"}
        self.assertEqual(run_rp.surprises(self.PLAN, record), ["the suite says WAITING, not PASSED"])

    def test_a_secret_wanted_of_a_client_that_signs_fails_as_expected(self):
        record = self.record("oidcc-client-test-client-secret-basic", "FAILED",
                             "login ended with HTTP 400 (not signed in)")
        self.assertEqual(run_rp.surprises({"key": "k", "private_key": True}, record), [])
        self.assertEqual(len(run_rp.surprises(self.PLAN, record)), 2)


class Tree(unittest.TestCase):
    def test_the_tree_is_the_manifests_version_the_commit_and_the_compiler(self):
        with tempfile.TemporaryDirectory() as root:
            def git(*args):
                subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@example.org"]
                               + list(args), check=True, capture_output=True)
            git("init", "-q")
            with open(os.path.join(root, "Cargo.toml"), "w") as f:
                f.write('[workspace]\nmembers = []\n\n[workspace.package]\nversion = "9.8.7"\n')
            git("add", "Cargo.toml")
            git("commit", "-q", "-m", "one")
            head = subprocess.run(["git", "-C", root, "rev-parse", "--short=12", "HEAD"],
                                  check=True, capture_output=True, text=True).stdout.strip()
            # The compiler is the one the tree's rustup selects, as cargo
            # builds with it; a recorded rustc and cargo stand first on the
            # path here.
            bin_dir = os.path.join(root, "bin")
            os.mkdir(bin_dir)
            for program, answer in (("rustc", "rustc 1.98.1 (1a2b3c4d5 2026-08-05)"),
                                    ("cargo", "cargo 1.98.1 (6e7f8a9b0 2026-08-01)")):
                with open(os.path.join(bin_dir, program), "w") as f:
                    f.write('#!/bin/sh\n[ "$*" = --version ] || exit 2\n[ -z "$NO_TOOLCHAIN" ] || exit 1\necho "%s"\n' % answer)
                os.chmod(os.path.join(bin_dir, program), 0o755)
            built = ", built with rustc 1.98.1 (1a2b3c4d5 2026-08-05) and cargo 1.98.1 (6e7f8a9b0 2026-08-01)"
            path = bin_dir + os.pathsep + os.environ["PATH"]
            with mock.patch.dict(os.environ, {"PATH": path}):
                self.assertEqual(run_rp.tree_of(root), "axess 9.8.7 at commit %s%s" % (head, built))
            with mock.patch.dict(os.environ, {"PATH": path, "NO_TOOLCHAIN": "1"}):
                self.assertEqual(run_rp.tree_of(root),
                                 "axess 9.8.7 at commit %s, built with a rustc that reports no version"
                                 " and a cargo that reports no version" % head)
            with open(os.path.join(root, "Cargo.toml"), "a") as f:
                f.write("# changed\n")
            with mock.patch.dict(os.environ, {"PATH": path}):
                self.assertEqual(run_rp.tree_of(root),
                                 "axess 9.8.7 at commit %s, with changes not committed%s" % (head, built))


if __name__ == "__main__":
    unittest.main(verbosity=2)
