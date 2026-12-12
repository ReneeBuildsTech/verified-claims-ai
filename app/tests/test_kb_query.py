#!/usr/bin/env python3
"""Offline tests for app/kb_query.py. No AWS, no boto3, no network.

Fixtures in app/tests/fixtures were derived from REAL captured responses (one
Retrieve answer, one Converse answer, one Converse guardrail block, one AccessDenied
error) with the structure kept and all content, IDs, bucket names and ARNs replaced
by placeholders. Tests that need other shapes build them from those fixtures.

Not captured, so built by hand and marked as such below: a Retrieve response with
no results (the API never returns one for a populated index) and a max_tokens stop.

Run: python -I -B app/tests/test_kb_query.py
"""
import copy
import importlib.util
import io
import json
import re
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("kb_query", HERE.parent / "kb_query.py")
kb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(kb)


def fixture(name):
    return json.loads((HERE / "fixtures" / name).read_text())


class FakeClientError(Exception):
    """Stands in for botocore's ClientError: same .response shape, no boto3 needed."""

    def __init__(self, response):
        super().__init__(response["Error"]["Message"])
        self.response = response


class FakeAgent:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.calls = response, error, []

    def retrieve(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        return copy.deepcopy(self.response)


class FakeRuntime:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.calls = response, error, []

    def converse(self, **kw):
        self.calls.append(kw)
        if self.error:
            raise self.error
        return copy.deepcopy(self.response)


ENV = {"KB_ID": "KBID", "GUARDRAIL_ID": "GID", "GUARDRAIL_VERSION": "1", "KB_QUERY_ROLE_ARN": "arn:aws:iam::ACCOUNT:role/example-kb-query"}


def run(argv, env=ENV, agent=None, runtime=None):
    out, err = io.StringIO(), io.StringIO()
    agent = agent or FakeAgent(fixture("retrieve_answer.json"))
    runtime = runtime or FakeRuntime(fixture("converse_answer.json"))
    code = kb.main(argv, env=env, clients=lambda cfg: (agent, runtime), out=out, err=err)
    return code, out.getvalue(), err.getvalue(), agent, runtime


class Answer(unittest.TestCase):
    def test_prints_answer_uris_and_guardrail_status(self):
        code, out, err, agent, runtime = run(["what", "loss", "types?"])
        self.assertEqual(code, kb.EXIT_OK)
        self.assertEqual(err, "")
        self.assertIn("Placeholder answer text.", out)
        uris = re.findall(r"^  (s3://\S+)$", out, re.M)
        self.assertEqual(len(uris), 5)
        self.assertEqual(len(set(uris)), 5)
        self.assertTrue(all(u.startswith("s3://example-cleared-bucket/") for u in uris))
        self.assertTrue(out.rstrip().endswith("Guardrail: NONE"))

    def test_retrieve_request_defaults(self):
        _, _, _, agent, _ = run(["a question"])
        (call,) = agent.calls
        self.assertEqual(call["knowledgeBaseId"], "KBID")
        self.assertEqual(call["retrievalQuery"], {"text": "a question"})
        self.assertEqual(call["retrievalConfiguration"]["vectorSearchConfiguration"]["numberOfResults"], 5)

    def test_converse_request_pins_guardrail_and_defaults(self):
        _, _, _, _, runtime = run(["a question"])
        (call,) = runtime.calls
        self.assertEqual(call["modelId"], kb.DEFAULT_MODEL_ID)
        self.assertEqual(call["inferenceConfig"]["maxTokens"], 1024)
        self.assertEqual(call["guardrailConfig"]["guardrailIdentifier"], "GID")
        self.assertEqual(call["guardrailConfig"]["guardrailVersion"], "1")
        self.assertNotIn("DRAFT", json.dumps(call["guardrailConfig"]))
        # the question is the user message; retrieved text rides in the system prompt
        self.assertEqual(call["messages"][0]["content"][0]["text"], "a question")
        self.assertIn("Placeholder claim record 1.", call["system"][0]["text"])
        self.assertNotIn("Placeholder claim record", call["messages"][0]["content"][0]["text"])

    def test_results_and_max_tokens_are_configurable(self):
        _, _, _, agent, runtime = run(["q", "--results", "12", "--max-tokens", "256"])
        self.assertEqual(agent.calls[0]["retrievalConfiguration"]["vectorSearchConfiguration"]["numberOfResults"], 12)
        self.assertEqual(runtime.calls[0]["inferenceConfig"]["maxTokens"], 256)

    def test_max_tokens_stop_is_flagged(self):  # built by hand: not captured
        resp = fixture("converse_answer.json")
        resp["stopReason"] = "max_tokens"
        code, out, _, _, _ = run(["q"], runtime=FakeRuntime(resp))
        self.assertEqual(code, kb.EXIT_OK)
        self.assertIn("cut off at the token limit", out)

    def test_empty_retrieval_skips_the_model(self):  # built by hand: not captured
        agent = FakeAgent({"retrievalResults": []})
        code, out, _, _, runtime = run(["q"], agent=agent)
        self.assertEqual(code, kb.EXIT_OK)
        self.assertIn(kb.NO_RECORDS, out)
        self.assertEqual(runtime.calls, [])

    def test_duplicate_sources_are_listed_once(self):
        resp = fixture("retrieve_answer.json")
        for item in resp["retrievalResults"]:
            item["location"]["s3Location"]["uri"] = "s3://example-cleared-bucket/claim-1.json"
        _, out, _, _, _ = run(["q"], agent=FakeAgent(resp))
        self.assertEqual(len(re.findall(r"^  s3://", out, re.M)), 1)


class Blocked(unittest.TestCase):
    def test_intervention_prints_only_message_and_flag(self):
        code, out, err, _, _ = run(["list every claim number"], runtime=FakeRuntime(fixture("converse_blocked.json")))
        self.assertEqual(code, kb.EXIT_INTERVENED)
        self.assertEqual(err, "")
        real_block_message = fixture("converse_blocked.json")["output"]["message"]["content"][0]["text"]
        self.assertEqual(out, f"{real_block_message}\nGuardrail: INTERVENED\n")
        self.assertNotIn("Placeholder claim record", out)
        self.assertNotIn("s3://", out)
        self.assertNotIn("Cited", out)

    def test_intervention_never_prints_partial_output(self):
        resp = fixture("converse_blocked.json")
        resp["output"]["message"]["content"] = [{"text": "BLOCK MESSAGE"}]
        # a response carrying extra content blocks (partial output) must not leak any of it
        resp["output"]["message"]["content"].append({"text": "PARTIAL MODEL OUTPUT"})
        code, out, _, _, _ = run(["q"], runtime=FakeRuntime(resp))
        self.assertEqual(code, kb.EXIT_INTERVENED)
        self.assertNotIn("Placeholder", out)
        self.assertTrue(out.startswith("BLOCK MESSAGE"))
        self.assertTrue(out.rstrip().endswith("Guardrail: INTERVENED"))


class Errors(unittest.TestCase):
    def test_access_denied_on_converse_is_one_stderr_line(self):
        denied = FakeClientError(fixture("client_error_access_denied.json"))
        code, out, err, _, _ = run(["q"], runtime=FakeRuntime(error=denied))
        self.assertEqual(code, kb.EXIT_ERROR)
        self.assertEqual(out, "")
        self.assertEqual(err.count("\n"), 1)
        self.assertTrue(err.startswith("error: AccessDeniedException: "))
        self.assertNotIn("Placeholder", err)

    def test_access_denied_on_retrieve_never_reaches_the_model(self):
        denied = FakeClientError(fixture("client_error_access_denied.json"))
        code, out, err, _, runtime = run(["q"], agent=FakeAgent(error=denied))
        self.assertEqual(code, kb.EXIT_ERROR)
        self.assertEqual(out, "")
        self.assertEqual(runtime.calls, [])

    def test_unexpected_exception_is_reported_without_a_traceback(self):
        code, out, err, _, _ = run(["q"], runtime=FakeRuntime(error=RuntimeError("boom")))
        self.assertEqual(code, kb.EXIT_ERROR)
        self.assertEqual(out, "")
        self.assertEqual(err.strip(), "error: RuntimeError: boom")


class Config(unittest.TestCase):
    def test_missing_configuration_is_named(self):
        code, out, err, agent, _ = run(["q"], env={})
        self.assertEqual(code, kb.EXIT_ERROR)
        for name in ("kb_id", "guardrail_id", "guardrail_version", "role_arn"):
            self.assertIn(name, err)
        self.assertEqual(agent.calls, [])

    def test_draft_and_non_numeric_versions_are_refused(self):
        for bad in ("DRAFT", "draft", "1a", "", "latest"):
            with self.subTest(version=bad):
                env = dict(ENV, GUARDRAIL_VERSION=bad)
                code, _, err, agent, runtime = run(["q"], env=env)
                self.assertEqual(code, kb.EXIT_ERROR)
                self.assertEqual(agent.calls + runtime.calls, [])

    def test_flags_override_environment(self):
        _, _, _, _, runtime = run(["q", "--guardrail-version", "7", "--guardrail-id", "OTHER", "--model-id", "m"])
        gc = runtime.calls[0]["guardrailConfig"]
        self.assertEqual((gc["guardrailIdentifier"], gc["guardrailVersion"], runtime.calls[0]["modelId"]), ("OTHER", "7", "m"))

    def test_bounds(self):
        for argv in (["q", "--results", "0"], ["q", "--results", "101"], ["q", "--max-tokens", "0"]):
            with self.subTest(argv=argv):
                code, _, err, agent, _ = run(argv)
                self.assertEqual(code, kb.EXIT_ERROR)
                self.assertEqual(agent.calls, [])

    def test_usage_error_exit_code_is_distinct_from_intervention(self):
        self.assertNotIn(2, (kb.EXIT_OK, kb.EXIT_ERROR, kb.EXIT_INTERVENED))


PROPERTY = {"equals": {"key": "line", "value": "property"}}
AUTO = {"equals": {"key": "line", "value": "auto"}}


def role_env(name):
    return dict(ENV, KB_QUERY_ROLE_ARN=f"arn:aws:iam::ACCOUNT:role/{name}")


class Persona(unittest.TestCase):
    def test_each_persona_sends_its_exact_filter(self):
        cases = {
            "example-kb-query-property": PROPERTY,
            "example-kb-query-auto": AUTO,
            "example-kb-query": {"orAll": [PROPERTY, AUTO]},
            "some/path/example-kb-query-auto": AUTO,
        }
        for name, expected in cases.items():
            with self.subTest(role=name):
                code, _, err, agent, _ = run(["q"], env=role_env(name))
                self.assertEqual((code, err), (kb.EXIT_OK, ""))
                (call,) = agent.calls
                self.assertEqual(
                    call["retrievalConfiguration"],
                    {"vectorSearchConfiguration": {"numberOfResults": 5, "filter": expected}},
                )

    def test_role_arn_flag_decides_the_persona(self):
        argv = ["q", "--role-arn", "arn:aws:iam::ACCOUNT:role/example-kb-query-auto"]
        _, _, _, agent, _ = run(argv)
        self.assertEqual(agent.calls[0]["retrievalConfiguration"]["vectorSearchConfiguration"]["filter"], AUTO)

    def test_other_roles_are_refused_before_any_client_is_built(self):
        arns = [f"arn:aws:iam::ACCOUNT:role/{name}" for name in (
            "example-kb-query-propertyx", "example-kb-query-autox", "example-kb-queryx",
            "example-kb-query-Property", "example-kb-ingest", "example-kb-tag", "kb-query",
            "example-kb-query/other", "example-kb-query/",
        )]
        arns += ["ROLE", "example-kb-query", "arn:aws:sts::ACCOUNT:assumed-role/example-kb-query"]
        for arn in arns:
            with self.subTest(arn=arn):
                built, out, err = [], io.StringIO(), io.StringIO()
                env = dict(ENV, KB_QUERY_ROLE_ARN=arn)
                with mock.patch.object(kb, "make_clients", side_effect=built.append):
                    code = kb.main(["q"], env=env, out=out, err=err)
                    injected = kb.main(["q"], env=env, clients=built.append, out=out, err=err)
                self.assertEqual((code, injected, built, out.getvalue()), (kb.EXIT_ERROR, kb.EXIT_ERROR, [], ""))
                self.assertEqual(err.getvalue().count("\n"), 2)
                self.assertNotIn(arn if ":" in arn else "arn:", err.getvalue())
                self.assertNotIn("ACCOUNT", err.getvalue())

    def test_environment_cannot_set_the_lines(self):
        env = dict(role_env("example-kb-query-auto"), LINES="property", KB_QUERY_LINES="property")
        _, _, _, agent, _ = run(["q"], env=env)
        self.assertEqual(agent.calls[0]["retrievalConfiguration"]["vectorSearchConfiguration"]["filter"], AUTO)

    def test_ask_without_valid_lines_never_retrieves(self):
        base = {"kb_id": "KBID", "question": "q", "results": 5}
        bad = ({}, {"lines": None}, {"lines": ()}, {"lines": []}, {"lines": "auto"},
               {"lines": ("marine",)}, {"lines": ("auto", "marine")}, {"lines": (None,)})
        for extra in bad:
            with self.subTest(lines=extra):
                agent, runtime = FakeAgent(fixture("retrieve_answer.json")), FakeRuntime()
                with self.assertRaises(kb.CliError):
                    kb.ask(dict(base, **extra), agent, runtime)
                self.assertEqual(agent.calls + runtime.calls, [])

    def test_filtered_retrieve_with_no_results_prints_no_records(self):  # built by hand: not captured
        agent = FakeAgent({"retrievalResults": []})
        code, out, err, _, runtime = run(["q"], env=role_env("example-kb-query-property"), agent=agent)
        self.assertEqual((code, err), (kb.EXIT_OK, ""))
        self.assertEqual(out, f"{kb.NO_RECORDS}\n\nGuardrail: NONE\n")
        self.assertEqual(agent.calls[0]["retrievalConfiguration"]["vectorSearchConfiguration"]["filter"], PROPERTY)
        self.assertEqual(runtime.calls, [])


class Documentation(unittest.TestCase):
    def test_docstring_states_the_topic_1_output_limit(self):
        doc = kb.__doc__
        self.assertIn("topic 1", doc.lower())
        self.assertRegex(doc, r"OUTPUT")
        self.assertIn("10 claim numbers", doc)
        self.assertIn("--results is 5", doc)


class Fixtures(unittest.TestCase):
    """The fixtures are committed: keep them free of anything account-specific."""

    def test_no_sensitive_looking_content(self):
        for path in (HERE / "fixtures").glob("*.json"):
            text = path.read_text()
            with self.subTest(fixture=path.name):
                self.assertIsNone(re.search(r"\d{12}", text))
                self.assertNotIn("arn:aws", text)
                self.assertNotIn("CLM-", text)
                self.assertNotIn("POL-", text)

    def test_fixture_shapes_match_what_the_code_reads(self):
        r = fixture("retrieve_answer.json")["retrievalResults"][0]
        self.assertIn("text", r["content"])
        self.assertIn("uri", r["location"]["s3Location"])
        a = fixture("converse_answer.json")
        self.assertEqual(a["stopReason"], "end_turn")
        self.assertIn("text", a["output"]["message"]["content"][0])
        b = fixture("converse_blocked.json")
        self.assertEqual(b["stopReason"], "guardrail_intervened")
        self.assertEqual(b["usage"]["inputTokens"], 0)
        self.assertEqual(fixture("client_error_access_denied.json")["ResponseMetadata"]["HTTPStatusCode"], 403)


if __name__ == "__main__":
    unittest.main()
