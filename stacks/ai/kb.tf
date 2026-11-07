# ---- Knowledge base on S3 Vectors, fed from the cleared bucket ----
# Chunking: NONE. Each cleared object is a few hundred bytes (~60 tokens), far under
# the embedding model's input limit, so one object is one chunk and a citation maps
# to exactly one claim.

locals {
  vector_bucket_name  = "${var.project}-kb-vectors-${local.account_id}"
  vector_index_name   = "claims"
  kb_name             = "${var.project}-kb"
  embedding_model_arn = "arn:aws:bedrock:${var.aws_region}::foundation-model/${var.embedding_model_id}"

  # Per-resource phase tag; project and ttl still come from the provider default_tags.
  kb_tags = { phase = var.kb_phase }
}

resource "aws_s3vectors_vector_bucket" "kb" {
  vector_bucket_name = local.vector_bucket_name
  force_destroy      = true # synthetic data only

  encryption_configuration {
    sse_type = "AES256" # SSE-S3; cannot be changed after creation
  }

  tags = local.kb_tags
}

resource "aws_s3vectors_index" "claims" {
  vector_bucket_name = aws_s3vectors_vector_bucket.kb.vector_bucket_name
  index_name         = local.vector_index_name

  data_type       = "float32"
  dimension       = var.embedding_dimensions
  distance_metric = "cosine"

  # Knowledge Bases keep the chunk text and their own metadata in these two keys;
  # S3 Vectors requires them to be non-filterable (limit: 10 keys per index).
  metadata_configuration {
    non_filterable_metadata_keys = ["AMAZON_BEDROCK_TEXT", "AMAZON_BEDROCK_METADATA"]
  }

  encryption_configuration {
    sse_type = "AES256"
  }

  tags = local.kb_tags
}

resource "aws_bedrockagent_knowledge_base" "claims" {
  name     = local.kb_name
  role_arn = aws_iam_role.kb_service.arn

  knowledge_base_configuration {
    type = "VECTOR"

    vector_knowledge_base_configuration {
      embedding_model_arn = local.embedding_model_arn

      embedding_model_configuration {
        bedrock_embedding_model_configuration {
          dimensions          = var.embedding_dimensions
          embedding_data_type = "FLOAT32"
        }
      }
    }
  }

  storage_configuration {
    type = "S3_VECTORS"

    s3_vectors_configuration {
      index_arn = aws_s3vectors_index.claims.index_arn
    }
  }

  tags = local.kb_tags

  # The service role's policy must exist before Bedrock validates the role.
  depends_on = [aws_iam_role_policy.kb_service]
}

resource "aws_bedrockagent_data_source" "cleared" {
  knowledge_base_id = aws_bedrockagent_knowledge_base.claims.id
  name              = "${var.project}-cleared"
  description       = "Cleared claims bucket (one JSON object per claim)."

  data_deletion_policy = "DELETE"

  data_source_configuration {
    type = "S3"

    s3_configuration {
      bucket_arn              = aws_s3_bucket.cleared.arn
      bucket_owner_account_id = local.account_id
    }
  }

  vector_ingestion_configuration {
    chunking_configuration {
      chunking_strategy = "NONE"
    }
  }
}
