# 0005. Chunking NONE: one object, one chunk, one citation

- **Status:** Accepted
- **Date:** 2026-11-07

## Context

The cleared bucket holds 200 JSON objects, one per claim, with four fields: claim number, policy number, loss date and
adjuster note (`data/generate.py`). `stacks/ai/kb.tf` records each object as "a few hundred bytes
(~60 tokens)", far under the embedding model's input limit. The 200 clean generated files measure 226 to 288 bytes,
mean 257. This was measured on 2026-11-07 on the gitignored generated files; the measurement is not reproduced in the
repo.

## Decision

- The data source sets chunking strategy `NONE`, so one object is one chunk and a citation maps to exactly one claim
  (`kb.tf`).
- Embedding model: Titan Text Embeddings V2 (`amazon.titan-embed-text-v2:0`), 1,024 dimensions, float32. The variable
  accepts 256, 512 or 1,024; 1,024 is the default. The S3 Vectors index uses cosine distance and the same dimension
  variable as the knowledge base.
- `app/kb_query.py` calls `Retrieve` with only a result count (default 5) and lists each distinct source once.
  - Note (2026-12-12): "only a result count" is superseded by [0010](0010-identity-aware-retrieval.md): each
    `Retrieve` call now also carries a filter on the claim's line of business.
- Ingestion result (evidence): 200 scanned, 200 indexed, 0 failed; the index holds 200 vectors with 200 distinct keys.
  The data deletion policy is `DELETE`.

## Consequences

**Benefits**
- A cited source is exactly one claim; no chunk splits a claim across sources.
- 20 varied queries at 25 results each returned 500 chunks from 189 distinct claims (evidence).

**Costs**
- Each retrieved chunk is a whole claim object, placed in full in the system prompt.

**Known limits**
- The choice depends on object size. If objects grew past the embedding model's input limit, `NONE` would have to be
  revisited (`kb.tf`).
- Retrieval is by embedding similarity over the whole object text. `kb_query.py` sets no search type.
- Nothing in the repo measures how well `Retrieve` finds a claim from a claim number or a policy number.
