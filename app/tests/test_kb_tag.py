#!/usr/bin/env python3
"""Offline tests for app/kb_tag.py. No AWS, no boto3, no network.

All objects are built by hand; nothing here was captured from a real bucket.

Run: python -I -B app/tests/test_kb_tag.py
"""
import ast
import contextlib
import importlib.util
import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("kb_tag", HERE.parent / "kb_tag.py")
kt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(kt)

BUCKET = "example-secret-bucket"
ARN = "arn:aws:iam::ACCOUNT_ID:role/example-secret-role"
ENV = {"CLEARED_BUCKET": BUCKET, "KB_TAG_ROLE_ARN": ARN}
EXPECTED = '{"metadataAttributes": {"line": {"value": {"type": "STRING", "stringValue": "%s"}, "includeForEmbedding": false}}}'


def claim(note):
    return json.dumps({"claim_number": "EXAMPLE", "adjuster_note": note}).encode()


def aws_error(code="AccessDenied"):
    """Stands in for botocore's ClientError: same .response shape, no boto3 needed."""
    message = f"User: {ARN} is not authorized on bucket {BUCKET}"
    exc = Exception(message)
    exc.response = {"Error": {"Code": code, "Message": message}}
    return exc


class FakeS3:
    def __init__(self, objects, page_size=1000, list_error=None, get_errors=None, put_errors=None):
        self.objects, self.page_size = dict(objects), page_size
        self.list_error, self.get_errors, self.put_errors = list_error, get_errors or {}, put_errors or {}
        self.puts, self.deletes, self.list_calls = [], [], []

    def list_objects_v2(self, **kw):
        self.list_calls.append(kw)
        if self.list_error:
            raise self.list_error
        keys = sorted(self.objects)
        start = int(kw.get("ContinuationToken", 0))
        end = start + self.page_size
        page = {"IsTruncated": end < len(keys)}
        if keys[start:end]:
            page["Contents"] = [{"Key": k} for k in keys[start:end]]
        if page["IsTruncated"]:
            page["NextContinuationToken"] = str(end)
        return page

    def get_object(self, Bucket, Key):
        if Key in self.get_errors:
            raise self.get_errors[Key]
        return {"Body": io.BytesIO(self.objects[Key])}

    def put_object(self, **kw):
        if kw["Key"] in self.put_errors:
            raise self.put_errors[kw["Key"]]
        self.puts.append(kw)
        self.objects[kw["Key"]] = kw["Body"]

    def delete_object(self, **kw):
        self.deletes.append(kw)

    def delete_objects(self, **kw):
        self.deletes.append(kw)


def run(s3, argv=(), env=ENV, clients=None):
    out, err = io.StringIO(), io.StringIO()
    code = kt.main(list(argv), env=env, clients=clients or (lambda cfg: s3), out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def two_claims():
    return {"a.json": claim("Reported fire loss."), "b.json": claim("Reported collision loss.")}


class Writing(unittest.TestCase):
    def test_dry_run_is_the_default_and_writes_nothing(self):
        s3 = FakeS3(two_claims())
        code, out, err = run(s3)
        self.assertEqual((code, err), (kt.EXIT_OK, ""))
        self.assertEqual(s3.puts, [])
        self.assertEqual(
            out,
            "Mode: dry run (nothing written; use --apply to write)\nClaims: 2\n  property: 1\n  auto: 1\n"
            "Metadata files written: 0\nOrphan metadata files: 0\nOther objects skipped: 0\n",
        )

    def test_apply_writes_one_file_per_claim_with_exact_content(self):
        s3 = FakeS3(two_claims())
        code, out, _ = run(s3, ["--apply"])
        self.assertEqual(code, kt.EXIT_OK)
        self.assertIn("Mode: apply\n", out)
        self.assertIn("Metadata files written: 2\n", out)
        self.assertEqual(
            {p["Key"]: (p["Bucket"], p["ContentType"], p["Body"]) for p in s3.puts},
            {
                "a.json.metadata.json": (BUCKET, "application/json", (EXPECTED % "property").encode()),
                "b.json.metadata.json": (BUCKET, "application/json", (EXPECTED % "auto").encode()),
            },
        )

    def test_rerun_overwrites_the_same_files_and_never_deletes(self):
        s3 = FakeS3(two_claims())
        run(s3, ["--apply"])
        first = dict(s3.objects)
        code, out, _ = run(s3, ["--apply"])
        self.assertEqual(code, kt.EXIT_OK)
        self.assertIn("Claims: 2\n", out)
        self.assertEqual(s3.objects, first)
        self.assertEqual(s3.deletes, [])

    def test_failed_write_stops_and_names_the_claim_file(self):
        s3 = FakeS3(two_claims(), put_errors={"b.json.metadata.json": aws_error()})
        code, out, err = run(s3, ["--apply"])
        self.assertEqual((code, out), (kt.EXIT_ERROR, ""))
        self.assertEqual(err, "error: write failed for b.json: AccessDenied; 1 of 2 metadata files were written\n")


class Classification(unittest.TestCase):
    CASES = {
        "water damage": "property",
        "wind damage": "property",
        "fire": "property",
        "theft": "property",
        "collision": "auto",
        "glass breakage": "auto",
    }

    def test_each_loss_type_maps_to_its_line(self):
        for loss, line in self.CASES.items():
            for text in (loss, loss.upper(), loss.title()):
                with self.subTest(loss=text):
                    s3 = FakeS3({"a.json": claim(f"Reported {text} loss.")})
                    code, _, _ = run(s3, ["--apply"])
                    self.assertEqual(code, kt.EXIT_OK)
                    self.assertEqual(s3.puts[0]["Body"], (EXPECTED % line).encode())

    def test_only_whole_words_count(self):
        for note in ("Damage near the fireplace.", "Backfire noted.", "Antitheft device.", "Collisions database."):
            with self.subTest(note=note):
                self.assertEqual(kt.classify(note), [])

    def test_the_same_loss_type_twice_is_one(self):
        self.assertEqual(kt.classify("Fire loss. The fire is out."), ["fire"])

    def test_loss_types_equal_the_generator_list(self):
        tree = ast.parse((HERE.parent.parent / "data" / "generate.py").read_text())
        (generated,) = [
            ast.literal_eval(node.value)
            for node in tree.body
            if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == ["LOSS_TYPES"]
        ]
        self.assertEqual(sorted(kt.LINE_BY_LOSS_TYPE), sorted(generated))


class AllOrNothing(unittest.TestCase):
    BAD = {
        "zero matches": (claim("Reported hail loss."), "names no loss type"),
        "two matches, two lines": (claim("Fire after a collision."), "names more than one loss type"),
        "two matches, one line": (claim("Fire and theft."), "names more than one loss type"),
        "bad JSON": (b"{not json", "unreadable: not valid JSON"),
        "not UTF-8": (b"\xff\xfe\x00", "unreadable: not valid JSON"),
        "no note": (b'{"claim_number": "EXAMPLE"}', "no adjuster_note"),
        "empty note": (claim("  "), "no adjuster_note"),
        "note not text": (claim(["fire"]), "no adjuster_note"),
        "not an object": (b'["fire"]', "no adjuster_note"),
    }

    def test_one_bad_claim_means_no_writes(self):
        for name, (body, reason) in self.BAD.items():
            with self.subTest(case=name):
                s3 = FakeS3(dict(two_claims(), **{"z/bad.json": body}))
                code, out, err = run(s3, ["--apply"])
                self.assertEqual((code, out), (kt.EXIT_ERROR, ""))
                self.assertEqual(s3.puts, [])
                self.assertEqual(err, f"error: 1 of 3 claims failed; nothing was written\n  bad.json: {reason}\n")

    def test_every_failing_claim_is_named(self):
        s3 = FakeS3({"a.json": b"x", "b.json": claim("fire"), "c.json": claim("hail")}, get_errors={"b.json": aws_error()})
        code, _, err = run(s3, ["--apply"])
        self.assertEqual(code, kt.EXIT_ERROR)
        self.assertEqual(s3.puts, [])
        self.assertIn("3 of 3 claims failed", err)
        self.assertIn("  b.json: unreadable: AccessDenied\n", err)

    def test_no_claims_is_an_error(self):
        others = {"notes.txt": b"", "gone.json.metadata.json": b"{}"}
        for name, objects in (("empty bucket", {}), ("no claim objects", others)):
            with self.subTest(case=name):
                s3 = FakeS3(objects)
                code, out, err = run(s3, ["--apply"])
                self.assertEqual((code, out), (kt.EXIT_ERROR, ""))
                self.assertEqual(err, "error: no claims found; nothing was written\n")
                self.assertEqual(s3.puts, [])


class Listing(unittest.TestCase):
    def test_pages_prefixes_orphans_and_other_objects(self):
        objects = {
            "a.json": claim("fire"),
            "a.json.metadata.json": b"{}",
            "one/b.json": claim("collision"),
            "one/two/c.json": claim("theft"),
            "one/two/gone.json.metadata.json": b"{}",
            "lost.json.metadata.json": b"{}",
            "readme.txt": b"",
            "one/": b"",
        }
        s3 = FakeS3(objects, page_size=2)
        code, out, _ = run(s3, ["--apply"])
        self.assertEqual(code, kt.EXIT_OK)
        self.assertEqual(len(s3.list_calls), 4)
        self.assertIn("Claims: 3\n  property: 2\n  auto: 1\n", out)
        self.assertIn("Orphan metadata files: 2\n", out)
        self.assertIn("Other objects skipped: 2\n", out)
        self.assertEqual(
            sorted(p["Key"] for p in s3.puts),
            ["a.json.metadata.json", "one/b.json.metadata.json", "one/two/c.json.metadata.json"],
        )
        self.assertEqual(s3.deletes, [])


class NothingSensitiveInOutput(unittest.TestCase):
    NOTE = "Reported fire loss for NOTE_MARKER."

    def assert_clean(self, text):
        for secret in (BUCKET, ARN, "arn:aws", "NOTE_MARKER"):
            self.assertNotIn(secret, text)

    def test_success_output(self):
        for argv in ([], ["--apply"]):
            code, out, err = run(FakeS3({"a.json": claim(self.NOTE)}), argv)
            self.assertEqual(code, kt.EXIT_OK)
            self.assert_clean(out + err)

    def test_aws_errors_print_the_code_only(self):
        objects = {"a.json": claim(self.NOTE)}
        fakes = {
            "list": FakeS3(objects, list_error=aws_error()),
            "get": FakeS3(objects, get_errors={"a.json": aws_error()}),
            "put": FakeS3(objects, put_errors={"a.json.metadata.json": aws_error()}),
        }
        for name, s3 in fakes.items():
            with self.subTest(call=name):
                code, out, err = run(s3, ["--apply"])
                self.assertEqual((code, out), (kt.EXIT_ERROR, ""))
                self.assertIn("AccessDenied", err)
                self.assert_clean(err)

    def test_role_assumption_failure(self):
        def denied(cfg):
            raise aws_error()

        code, out, err = run(None, clients=denied)
        self.assertEqual((code, out, err), (kt.EXIT_ERROR, "", "error: AccessDenied\n"))

    def test_other_exceptions_print_the_type_only(self):
        code, out, err = run(FakeS3({}, list_error=ValueError(f'Invalid bucket name "{BUCKET}"')))
        self.assertEqual((code, out, err), (kt.EXIT_ERROR, "", "error: ValueError\n"))

    def test_usage_error_does_not_echo_arguments(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            kt.main([BUCKET, ARN], env=ENV)
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("invalid arguments", err.getvalue())
        self.assert_clean(out.getvalue() + err.getvalue())


class Config(unittest.TestCase):
    def capture(self, argv=(), env=ENV):
        seen = []

        def clients(cfg):
            seen.append(cfg)
            return FakeS3(two_claims())

        code, _, err = run(None, argv, env=env, clients=clients)
        return code, err, seen

    def test_missing_configuration_is_named(self):
        code, err, seen = self.capture(env={})
        self.assertEqual((code, seen), (kt.EXIT_ERROR, []))
        self.assertEqual(err, "error: missing configuration: bucket, role_arn\n")

    def test_environment_and_default_region(self):
        _, _, (cfg,) = self.capture()
        self.assertEqual(cfg, {"bucket": BUCKET, "role_arn": ARN, "region": "us-east-1", "apply": False})
        _, _, (cfg,) = self.capture(env=dict(ENV, AWS_REGION="us-west-2"))
        self.assertEqual(cfg["region"], "us-west-2")

    def test_flags_override_environment(self):
        argv = ["--bucket", "b", "--role-arn", "r", "--region", "g"]
        _, _, (cfg,) = self.capture(argv, env=dict(ENV, AWS_REGION="us-west-2"))
        self.assertEqual((cfg["bucket"], cfg["role_arn"], cfg["region"]), ("b", "r", "g"))

    def test_make_clients_assumes_the_role(self):
        boto3 = types.ModuleType("boto3")
        boto3.client, boto3.Session = mock.MagicMock(), mock.MagicMock()
        with mock.patch.dict(sys.modules, {"boto3": boto3}):
            kt.make_clients({"role_arn": ARN, "region": "us-east-1"})
        call = boto3.client.return_value.assume_role.call_args.kwargs
        self.assertEqual((call["RoleArn"], call["RoleSessionName"]), (ARN, "kb-tag-cli"))
        boto3.Session.return_value.client.assert_called_once_with("s3")


if __name__ == "__main__":
    unittest.main()
