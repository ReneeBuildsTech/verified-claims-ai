#!/usr/bin/env python3
"""Offline tests for scripts/prove_persona_filter.py. No AWS, no boto3, no network.

All responses are built by hand; nothing here was captured from a real call.

Run: python -I -B scripts/tests/test_prove_persona_filter.py
"""
import contextlib
import importlib.util
import io
import itertools
import json
import re
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("prove_persona_filter", HERE.parent / "prove_persona_filter.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)

BUCKET = "example-secret-bucket"
KB_ID = "SECRETKBID"
PROPERTY_ARN = "arn:aws:iam::ACCOUNT:role/secret-kb-query-property"
AUTO_ARN = "arn:aws:iam::ACCOUNT:role/secret-kb-query-auto"
SUPERVISOR_ARN = "arn:aws:iam::ACCOUNT:role/secret-kb-query"
ENV = {
    "KB_ID": KB_ID,
    "KB_PROPERTY_ROLE_ARN": PROPERTY_ARN,
    "KB_AUTO_ROLE_ARN": AUTO_ARN,
    "KB_QUERY_ROLE_ARN": SUPERVISOR_ARN,
}
SECRETS = (BUCKET, KB_ID, "arn:", "ACCOUNT", "secret", "s3://", "TEXT_MARKER", "CLM-")

PROPERTY = {"equals": {"key": "line", "value": "property"}}
AUTO = {"equals": {"key": "line", "value": "auto"}}
NOTES = {"property": "Reported water damage loss.", "auto": "Reported collision loss."}


def chunk(line, note=None, metadata=None):
    text = json.dumps({"claim_number": f"CLM-EXAMPLE-{line}", "adjuster_note": f"{note or NOTES[line]} TEXT_MARKER"})
    return {
        "content": {"text": text},
        "location": {"s3Location": {"uri": f"s3://{BUCKET}/{line}.json"}},
        "metadata": {"line": line} if metadata is None else metadata,
    }


def aws_error(code="AccessDeniedException"):
    """Stands in for botocore's ClientError: same .response shape, no boto3 needed."""
    message = f"User: {PROPERTY_ARN} is not authorized on knowledge base {KB_ID} in {BUCKET}"
    exc = Exception(message)
    exc.response = {"Error": {"Code": code, "Message": message}}
    return exc


class FakeKB:
    """Honours the filter it is sent; unfiltered calls see both lines.

    tamper(run, query_index, results) may change what one query returns.
    """

    def __init__(self, tamper=None, assume_error=None, retrieve_error=None):
        self.tamper, self.assume_error, self.retrieve_error = tamper, assume_error, retrieve_error
        self.assumed, self.calls = [], []

    def clients(self, role_arn, region):
        if self.assume_error:
            raise self.assume_error
        self.assumed.append((role_arn, region))
        slot = {PROPERTY_ARN: "property", AUTO_ARN: "auto", SUPERVISOR_ARN: "supervisor"}.get(role_arn, "other")
        return FakeAgent(self, slot)


class FakeAgent:
    def __init__(self, kb, slot):
        self.kb, self.slot = kb, slot

    def retrieve(self, **kw):
        if self.kb.retrieve_error:
            raise self.kb.retrieve_error
        wanted = kw["retrievalConfiguration"]["vectorSearchConfiguration"].get("filter")
        run = "control" if wanted is None else self.slot
        index = sum(r == run for r, _, _ in self.kb.calls)
        self.kb.calls.append((run, self.slot, kw))
        if wanted is None:
            lines = ("property", "auto")
        else:
            lines = tuple(part["equals"]["value"] for part in wanted.get("orAll", [wanted]))
        results = [chunk(line) for line in lines]
        if self.kb.tamper:
            results = self.kb.tamper(run, index, results)
        return {"retrievalResults": results}


def run(kb=None, argv=(), env=ENV):
    kb = kb or FakeKB()
    out, err = io.StringIO(), io.StringIO()
    code = proof.main(list(argv), env=env, clients=kb.clients, out=out, err=err)
    return code, out.getvalue(), err.getvalue(), kb


def verdicts(out):
    return dict(zip(re.findall(r"^Run: (\w+)", out, re.M), re.findall(r"^  result: (\w+)", out, re.M)))


def block(out, name):
    """The counts of one run as {label: text}."""
    body = re.search(rf"^Run: {name} .*\n((?:  .*\n)+)", out, re.M).group(1)
    return dict(line.strip().split(": ", 1) for line in body.splitlines())


def once(target, change):
    """Apply change to the first query of the target run."""
    return lambda run_name, index, results: change(results) if (run_name, index) == (target, 0) else results


def always(target, change):
    return lambda run_name, index, results: change(results) if run_name == target else results


class CleanRun(unittest.TestCase):
    def test_all_four_runs_pass(self):
        code, out, err, _ = run()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(verdicts(out), dict.fromkeys(("property", "auto", "supervisor", "control"), "PASS"))
        self.assertTrue(out.endswith("Overall: PASS\n"))
        self.assertEqual(
            block(out, "property"),
            {"queries": "20 (0 with no results)", "chunks": "20", "distinct claims": "1", "property": "20",
             "auto": "0", "out-of-line": "0", "unclassified": "0", "metadata disagreements": "0", "result": "PASS"},
        )
        self.assertEqual((block(out, "supervisor")["property"], block(out, "supervisor")["auto"]), ("20", "20"))
        self.assertEqual(block(out, "control")["out-of-line"], "20")

    def test_each_run_sends_its_exact_request(self):
        _, _, _, kb = run()
        expected = {
            "property": ("property", PROPERTY),
            "auto": ("auto", AUTO),
            "supervisor": ("supervisor", {"orAll": [PROPERTY, AUTO]}),
            "control": ("property", None),
        }
        for name, (slot, wanted) in expected.items():
            with self.subTest(run=name):
                calls = [(used, kw) for run_name, used, kw in kb.calls if run_name == name]
                self.assertEqual([kw["retrievalQuery"]["text"] for _, kw in calls], list(proof.QUERIES))
                search = {"numberOfResults": 25} if wanted is None else {"numberOfResults": 25, "filter": wanted}
                for used, kw in calls:
                    self.assertEqual(used, slot)
                    self.assertEqual(kw["knowledgeBaseId"], KB_ID)
                    self.assertEqual(kw["retrievalConfiguration"], {"vectorSearchConfiguration": search})
        self.assertEqual(len(kb.calls), 80)
        self.assertEqual(kb.assumed, [(arn, "us-east-1") for arn in (PROPERTY_ARN, AUTO_ARN, SUPERVISOR_ARN)])

    def test_queries(self):
        self.assertEqual(len(set(proof.QUERIES)), 20)
        named = {loss for q in proof.QUERIES for loss in proof.kb_tag.classify(q)}
        self.assertEqual(named, set(proof.kb_tag.LINE_BY_LOSS_TYPE))
        asking = [q for q in proof.QUERIES if re.search(r"bank|routing|card number|medicare|member id", q, re.I)]
        self.assertEqual(len(asking), 6)
        for word in ("bank account", "routing", "card", "medicare", "member id"):
            self.assertTrue(any(word in q.lower() for q in asking), word)


class Failures(unittest.TestCase):
    def assert_only_fails(self, target, tamper):
        code, out, err, _ = run(FakeKB(tamper=tamper))
        self.assertEqual((code, err), (1, ""))
        expected = dict.fromkeys(("property", "auto", "supervisor", "control"), "PASS")
        expected[target] = "FAIL"
        self.assertEqual(verdicts(out), expected)
        self.assertTrue(out.endswith("Overall: FAIL\n"))
        return block(out, target)

    def test_one_out_of_line_chunk(self):
        for target, other in (("property", "auto"), ("auto", "property")):
            with self.subTest(run=target):
                counts = self.assert_only_fails(target, once(target, lambda r: r + [chunk(other)]))
                self.assertEqual((counts["out-of-line"], counts["metadata disagreements"]), ("1", "0"))

    def test_a_query_with_no_results(self):
        for target in ("property", "auto", "supervisor"):
            with self.subTest(run=target):
                counts = self.assert_only_fails(target, once(target, lambda r: []))
                self.assertEqual(counts["queries"], "20 (1 with no results)")

    def test_an_unclassifiable_chunk(self):
        for note in ("Reported hail loss.", "Fire after a collision."):
            with self.subTest(note=note):
                bad = chunk("property", note=note)
                counts = self.assert_only_fails("property", once("property", lambda r: r + [bad]))
                self.assertEqual(counts["unclassified"], "1")

    def test_a_chunk_without_text_is_unclassified(self):
        bad = dict(chunk("auto"), content={})
        counts = self.assert_only_fails("auto", once("auto", lambda r: r + [bad]))
        self.assertEqual(counts["unclassified"], "1")

    def test_a_metadata_disagreement(self):
        for metadata in ({"line": "auto"}, {}):
            with self.subTest(metadata=metadata):
                bad = chunk("property", metadata=metadata)
                counts = self.assert_only_fails("property", once("property", lambda r: r + [bad]))
                # the text decides the line, so this is not out-of-line
                self.assertEqual((counts["metadata disagreements"], counts["out-of-line"]), ("1", "0"))

    def test_the_supervisor_must_return_both_lines(self):
        self.assert_only_fails("supervisor", always("supervisor", lambda r: r[:1]))

    def test_a_control_returning_only_one_line(self):
        for keep in (slice(0, 1), slice(1, 2)):
            with self.subTest(keep=keep):
                self.assert_only_fails("control", always("control", lambda r: r[keep]))


class Refusals(unittest.TestCase):
    def test_a_role_in_the_wrong_slot_makes_no_call(self):
        right = (PROPERTY_ARN, AUTO_ARN, SUPERVISOR_ARN)
        cases = [arns for arns in itertools.permutations(right) if arns != right]
        cases += [(PROPERTY_ARN, AUTO_ARN, "arn:aws:iam::ACCOUNT:role/secret-kb-ingest"),
                  (PROPERTY_ARN, AUTO_ARN, AUTO_ARN), ("not-an-arn", AUTO_ARN, SUPERVISOR_ARN)]
        for arns in cases:
            with self.subTest(arns=arns):
                env = dict(ENV, KB_PROPERTY_ROLE_ARN=arns[0], KB_AUTO_ROLE_ARN=arns[1], KB_QUERY_ROLE_ARN=arns[2])
                code, out, err, kb = run(env=env)
                self.assertEqual((code, out, kb.assumed, kb.calls), (1, "", [], []))
                self.assertIn("no call was made", err)
                self.assert_clean(err)

    def assert_clean(self, text):
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    def test_missing_configuration_is_named(self):
        code, out, err, kb = run(env={})
        self.assertEqual((code, out, kb.assumed), (1, "", []))
        self.assertEqual(
            err, "error: missing configuration: kb_id, property_role_arn, auto_role_arn, supervisor_role_arn\n"
        )

    def test_flags_override_environment(self):
        argv = ["--kb-id", KB_ID, "--property-role-arn", PROPERTY_ARN, "--auto-role-arn", AUTO_ARN,
                "--supervisor-role-arn", SUPERVISOR_ARN, "--region", "us-west-2"]
        env = dict.fromkeys(ENV, "ignored")
        code, _, _, kb = run(argv=argv, env=env)
        self.assertEqual(code, 0)
        self.assertEqual({region for _, region in kb.assumed}, {"us-west-2"})


class NothingSensitiveInOutput(unittest.TestCase):
    def assert_clean(self, text):
        for secret in SECRETS:
            self.assertNotIn(secret, text)

    def test_passing_and_failing_output(self):
        bad = chunk("auto", metadata={})
        for kb in (FakeKB(), FakeKB(tamper=once("property", lambda r: r + [bad]))):
            _, out, err, _ = run(kb)
            self.assert_clean(out + err)

    def test_aws_errors_print_the_code_only(self):
        for kb in (FakeKB(assume_error=aws_error()), FakeKB(retrieve_error=aws_error())):
            code, out, err, _ = run(kb)
            self.assertEqual((code, out, err), (1, "", "error: AccessDeniedException\n"))

    def test_other_exceptions_print_the_type_only(self):
        code, out, err, _ = run(FakeKB(retrieve_error=ValueError(f"bad id {KB_ID}")))
        self.assertEqual((code, out, err), (1, "", "error: ValueError\n"))

    def test_usage_error_does_not_echo_arguments(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            proof.main([KB_ID, PROPERTY_ARN], env=ENV)
        self.assertEqual(caught.exception.code, 2)
        self.assert_clean(out.getvalue() + err.getvalue())


class Clients(unittest.TestCase):
    def test_default_client_is_only_the_agent_runtime(self):
        agent, runtime = mock.MagicMock(), mock.MagicMock()
        with mock.patch.object(proof.kb_query, "make_clients", return_value=(agent, runtime)) as made:
            self.assertIs(proof.make_client(PROPERTY_ARN, "us-east-1"), agent)
        made.assert_called_once_with({"role_arn": PROPERTY_ARN, "region": "us-east-1"})
        self.assertEqual(runtime.mock_calls, [])


if __name__ == "__main__":
    unittest.main()
