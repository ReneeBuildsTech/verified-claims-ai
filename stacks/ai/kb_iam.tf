# ---- IAM for the knowledge base: service role + five roles for people and the CLI ----

locals {
  kb_arn              = aws_bedrockagent_knowledge_base.claims.arn
  kb_service_name     = "${var.project}-kb-service"
  kb_query_name       = "${var.project}-kb-query"
  kb_ingest_name      = "${var.project}-kb-ingest"
  kb_trust_source_arn = "arn:aws:bedrock:${var.aws_region}:${local.account_id}:knowledge-base/${var.kb_trust_pin_id == "" ? "*" : var.kb_trust_pin_id}"

  # The profile plus every foundation-model ARN it can route to (read from the
  # live profile, so a Region added to the profile shows up in the next plan).
  generation_profile_arn = data.aws_bedrock_inference_profile.generation.inference_profile_arn
  generation_model_arns  = [for m in data.aws_bedrock_inference_profile.generation.models : m.model_arn]

  # Numbered version, never DRAFT.
  guardrail_version_arn = "${aws_bedrock_guardrail.claims.guardrail_arn}:${aws_bedrock_guardrail_version.claims.version}"
}

data "aws_bedrock_inference_profile" "generation" {
  inference_profile_id = var.bedrock_model_id
}

# ---- KB service role (assumed by Bedrock) ----

data "aws_iam_policy_document" "kb_service_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["bedrock.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.kb_trust_source_arn]
    }
  }
}

resource "aws_iam_role" "kb_service" {
  name               = local.kb_service_name
  assume_role_policy = data.aws_iam_policy_document.kb_service_trust.json
  tags               = local.kb_tags
}

# Only the cleared bucket (read-only). The raw bucket is deliberately not
# referenced anywhere in this policy.
data "aws_iam_policy_document" "kb_service" {
  statement {
    sid       = "ListClearedBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.cleared.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "ReadClearedObjects"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.cleared.arn}/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "EmbedWithOneModel"
    actions   = ["bedrock:InvokeModel"]
    resources = [local.embedding_model_arn]
  }

  # The five actions the S3 Vectors section of the KB service-role docs lists,
  # on this one index.
  statement {
    sid = "ThisVectorIndexOnly"
    actions = [
      "s3vectors:GetIndex",
      "s3vectors:PutVectors",
      "s3vectors:GetVectors",
      "s3vectors:DeleteVectors",
      "s3vectors:QueryVectors",
    ]
    resources = [aws_s3vectors_index.claims.index_arn]
  }
}

resource "aws_iam_role_policy" "kb_service" {
  name   = "kb-service"
  role   = aws_iam_role.kb_service.id
  policy = data.aws_iam_policy_document.kb_service.json
}

# ---- kb-query: ask questions, nothing else ----

data "aws_iam_policy_document" "kb_query_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.kb_query_principal_arns
    }
  }
}

resource "aws_iam_role" "kb_query" {
  name               = local.kb_query_name
  assume_role_policy = data.aws_iam_policy_document.kb_query_trust.json
  tags               = local.kb_tags
}

data "aws_iam_policy_document" "kb_query" {
  statement {
    sid       = "RetrieveFromThisKb"
    actions   = ["bedrock:Retrieve"]
    resources = [local.kb_arn]
  }

  # Allowed only when the request names this guardrail at its pinned numbered
  # version. There is no other InvokeModel allow, so a call without the guardrail
  # (or with DRAFT or another version) is an implicit deny.
  statement {
    sid     = "InvokeGenerationModelWithThisGuardrailOnly"
    actions = ["bedrock:InvokeModel"]
    resources = concat(
      [local.generation_profile_arn],
      local.generation_model_arns,
    )

    condition {
      test     = "StringEquals"
      variable = "bedrock:GuardrailIdentifier"
      values   = [local.guardrail_version_arn]
    }
  }

  statement {
    sid       = "ApplyThisGuardrail"
    actions   = ["bedrock:ApplyGuardrail"]
    resources = [aws_bedrock_guardrail.claims.guardrail_arn]
  }
}

resource "aws_iam_role_policy" "kb_query" {
  name   = "kb-query"
  role   = aws_iam_role.kb_query.id
  policy = data.aws_iam_policy_document.kb_query.json
}

# ---- kb-ingest: run and watch ingestion jobs, nothing else ----

data "aws_iam_policy_document" "kb_ingest_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = var.kb_ingest_principal_arns
    }
  }
}

resource "aws_iam_role" "kb_ingest" {
  name               = local.kb_ingest_name
  assume_role_policy = data.aws_iam_policy_document.kb_ingest_trust.json
  tags               = local.kb_tags
}

data "aws_iam_policy_document" "kb_ingest" {
  statement {
    sid = "IngestionJobsOnThisKb"
    actions = [
      "bedrock:StartIngestionJob",
      "bedrock:GetIngestionJob",
      "bedrock:ListIngestionJobs",
    ]
    resources = [local.kb_arn]
  }
}

resource "aws_iam_role_policy" "kb_ingest" {
  name   = "kb-ingest"
  role   = aws_iam_role.kb_ingest.id
  policy = data.aws_iam_policy_document.kb_ingest.json
}

# ---- persona query roles: same trust and permissions as kb-query ----

resource "aws_iam_role" "kb_query_persona" {
  for_each = toset(["property", "auto"])

  name               = "${local.kb_query_name}-${each.key}"
  assume_role_policy = data.aws_iam_policy_document.kb_query_trust.json
  tags               = local.kb_tags
}

resource "aws_iam_role_policy" "kb_query_persona" {
  for_each = aws_iam_role.kb_query_persona

  name   = "kb-query"
  role   = each.value.id
  policy = data.aws_iam_policy_document.kb_query.json
}

# ---- kb-tag: read cleared objects and write their metadata sidecars, nothing else ----

resource "aws_iam_role" "kb_tag" {
  name               = "${var.project}-kb-tag"
  assume_role_policy = data.aws_iam_policy_document.kb_ingest_trust.json
  tags               = local.kb_tags
}

data "aws_iam_policy_document" "kb_tag" {
  statement {
    sid       = "ListClearedBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.cleared.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "ReadClearedObjects"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.cleared.arn}/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid       = "WriteMetadataSidecarsOnly"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cleared.arn}/*.metadata.json"]

    condition {
      test     = "StringEquals"
      variable = "aws:ResourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role_policy" "kb_tag" {
  name   = "kb-tag"
  role   = aws_iam_role.kb_tag.id
  policy = data.aws_iam_policy_document.kb_tag.json
}
