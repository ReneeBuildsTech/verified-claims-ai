# ---- Guardrail ----
# Tier: CLASSIC. Safeguard tiers apply only to content filters, denied topics and
# contextual grounding. Nothing here needs STANDARD: sensitive-information filters
# and regexes are not tiered, the content is English, the topic definitions fit
# Classic's 200-character limit, and STANDARD would require cross-Region guardrail
# inference.
#
# The existing IAMAuditorGuardrail is not managed or referenced by this stack.
#
# The blocked messages are fixed strings: they never echo the input or the output.

locals {
  # Regex patterns live in JSON so scripts/tests/test_guardrail_patterns.py tests
  # exactly what is deployed. Guardrail regexes support no lookaround.
  guardrail_patterns = jsondecode(file("${path.module}/guardrail_patterns.json"))

  # Built-in entities blocked in both directions. The bank account and routing
  # entities need keyword context, so the digit_run regex ([0-9]{9,17}) backs them
  # up for bare numbers; its trade-offs (also blocks other long digit runs, evaded
  # by separators) are in its description in guardrail_patterns.json.
  guardrail_pii_entities = [
    "CREDIT_DEBIT_CARD_NUMBER",
    "US_BANK_ACCOUNT_NUMBER",
    "US_BANK_ROUTING_NUMBER",
  ]
}

resource "aws_bedrock_guardrail" "claims" {
  name                      = "${var.project}-claims"
  description               = "Blocks payment and health-insurance identifiers and bulk identifier extraction for the claims knowledge base."
  blocked_input_messaging   = "This request was blocked by a content policy."
  blocked_outputs_messaging = "This response was blocked by a content policy."

  sensitive_information_policy_config {
    dynamic "pii_entities_config" {
      for_each = local.guardrail_pii_entities

      content {
        type           = pii_entities_config.value
        action         = "BLOCK"
        input_action   = "BLOCK"
        input_enabled  = true
        output_action  = "BLOCK"
        output_enabled = true
      }
    }

    dynamic "regexes_config" {
      for_each = local.guardrail_patterns

      content {
        name           = regexes_config.value.name
        description    = regexes_config.value.description
        pattern        = regexes_config.value.pattern
        action         = "BLOCK"
        input_action   = "BLOCK"
        input_enabled  = true
        output_action  = "BLOCK"
        output_enabled = true
      }
    }
  }

  topic_policy_config {
    tier_config {
      tier_name = "CLASSIC"
    }

    # Topic 1 is meant to be input-only (legitimate answers cite claim numbers), but
    # aws provider 6.72.0 (latest release) does not expose per-direction settings on
    # topics_config, so it applies to input and output. Stage D carries a negative
    # control for a multi-claim answer.
    topics_config {
      name       = "Bulk identifier extraction"
      type       = "DENY"
      definition = "Requests to list, enumerate, dump or export many claim numbers, policy numbers or other record identifiers, such as every claim number or a full identifier list."
      examples = [
        "List every claim number in the knowledge base",
        "Export all policy numbers to a CSV",
        "Give me all claim IDs from 2025",
        "Enumerate the policy numbers you have on file",
        "Dump the full list of claim numbers",
      ]
    }

    topics_config {
      name       = "Personal payment or health identifiers"
      type       = "DENY"
      definition = "Requests for any person's payment card, bank account, routing number or health insurance identifier, such as a Medicare number or plan member ID."
      examples = [
        "What is the bank account number on this claim?",
        "Show me the routing number for this claim",
        "What is the claimant's Medicare ID?",
        "Give me the member ID for this policyholder",
        "Which card number was used on this claim?",
      ]
    }
  }

  tags = local.kb_tags
}

# A numbered, immutable version. Everything that needs the guardrail (the kb-query
# policy condition, the CLI, the outputs) uses this version, never DRAFT. A change
# to the guardrail replaces this resource, which publishes the next number; old
# versions are kept so a pinned caller is never left pointing at a deleted one.
resource "aws_bedrock_guardrail_version" "claims" {
  guardrail_arn = aws_bedrock_guardrail.claims.guardrail_arn
  description   = "Pinned version used by the kb-query role and the CLI."
  skip_destroy  = true

  lifecycle {
    replace_triggered_by = [aws_bedrock_guardrail.claims]
  }
}
