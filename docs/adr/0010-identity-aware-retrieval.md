# 0010. Identity-aware retrieval by line of business

- **Status:** Accepted
- **Date:** 2026-12-12

## Context

Before this decision every caller of the knowledge base could retrieve any of the 200 cleared claims. The project models
a property and casualty insurer's claims-handling platform on synthetic data, so an adjuster should see only the claims
in their own line of business.

The claim records have no line-of-business field, and no custom metadata was attached to any object.

## Decision

**Access rule.** A claim's line is assigned from the loss type in its adjuster note. This is a mapping chosen for this
build, not a property of the data: theft and glass breakage could reasonably sit in either line.

| Persona | Role | Loss types | Claims |
|---|---|---|---|
| Property adjuster | kb-query-property | water damage, wind damage, fire, theft | 124 |
| Auto adjuster | kb-query-auto | collision, glass breakage | 76 |
| Supervisor | kb-query | all | 200 |

**Tags.** After the copy to the cleared bucket, a separate step (`app/kb_tag.py`) writes `<file>.json.metadata.json`
next to each claim, then ingestion runs again:

```json
{"metadataAttributes": {"line": {"value": {"type": "STRING", "stringValue": "property"}, "includeForEmbedding": false}}}
```

A note matching no loss type, or more than one, fails the run before anything is written. Macie, the Lambda and the
generator are unchanged.

**Tagging role.** kb-tag may list and read the cleared bucket and write only `*.metadata.json` objects in it. Its trust
uses the same principals as kb-ingest. The kb-service, kb-query and kb-ingest permissions are unchanged.

**Caller identity.** The CLI derives the persona from the name of the role it is asked to assume. An unrecognized role
is refused. The two persona roles have the same three permissions as kb-query and the same trusted principals.

**Filter.** Every `Retrieve` made by the application carries a filter. Property and auto use `equals` on `line`; the
supervisor uses `orAll` of both values. A call to `ask()` without allowed lines is refused. An untagged claim is
therefore returned to no one through the application.

**Proof.** A 20-query `Retrieve` scan per persona counts chunks from outside its lines, with one unfiltered run under
the property role as a control. Results are in `docs/evidence/phase1-identity-retrieval.md`.

## Consequences

**Benefits**
- Results are narrowed before they reach the model.
- A persona is selected by assuming a role, which IAM trust policy controls, not by typing its name.
- With invocation logging on, each model call records which persona role made it.
- The scan and copy evidence stays valid: neither step changes.

**Costs**
- Three more roles, one more manual step after each copy, and a second ingestion.
- `ask()` now requires allowed lines, so the Phase 2 claims API needs a matching change when it is rebased.

**Known limits**
- **The application enforces the rule, not IAM.** Each persona role holds `Retrieve` on the whole knowledge base, so
  its holder can call the API directly with no filter or a different one. The rule holds only where the user does not
  hold that permission, for example behind an API.
- In this deployment the same IAM user is trusted to assume every persona role, as in ADR 0004.
- Whoever can write a metadata file can change who sees a claim. That includes the principals trusted to run
  ingestion, who can also assume kb-tag. The Lambda role can also write to the cleared bucket, so the tagger must run
  again after every copy.
- After tagging, a rerun of the copy Lambda counts the metadata files too, so `clearedTotal` would read 400, not 200.
- `Retrieve` calls are CloudTrail data events, which are not logged by default.
- The guardrail can block legitimate questions about one loss type, depending on wording (evidence file). The capture
  questions use a wording that passed for every persona.

## Alternatives considered

- **Generator writes the tags, Lambda copies them.** Requires a new Macie scan and new evidence.
- **Lambda writes the tags at copy time.** Removes the manual step but changes the Lambda and its copy evidence. A
  reasonable later change.
- **Filter the results in the application after retrieval.** A top-5 search can be left with few or no results, and
  out-of-line text still reaches the application.
- **A persona command-line flag.** Simpler, but anyone running the CLI could name any persona.
- **A separate knowledge base per line.** IAM could then enforce the split, at the price of duplicate indexes and
  ingestion, and a supervisor would have to merge two searches.
