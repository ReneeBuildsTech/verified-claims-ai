# ---- Custom data identifiers ----
# The managed identifiers have no detector for bank routing numbers or for the
# commercial plan member ID the synthetic claims carry, so the first job (managed
# identifiers only) could not flag objects that held only those types.
#
# Macie's regex dialect accepts \b (verified with test-custom-data-identifier; see
# scripts/prove_custom_identifiers.py). Keywords are case-insensitive and must sit
# within maximum_match_distance characters of the match.
# Both are passed to the Macie job by scripts/macie_job.sh via CUSTOM_IDENTIFIER_IDS.

resource "aws_macie2_custom_data_identifier" "routing_number" {
  name        = "${var.project}-routing-number"
  description = "US bank routing number: exactly 9 digits, only near the keyword 'routing number' or 'routing'. The regex cannot verify the ABA checksum, so keyword proximity is what limits false positives; \\b keeps it from matching inside longer digit runs such as 10-17 digit bank account numbers."

  regex                  = "\\b[0-9]{9}\\b"
  keywords               = ["routing number", "routing"]
  maximum_match_distance = 30

  depends_on = [aws_macie2_account.this]
}

resource "aws_macie2_custom_data_identifier" "commercial_member_id" {
  name        = "${var.project}-commercial-member-id"
  description = "Commercial health plan member ID: exactly 3 uppercase letters followed by 9 digits, only near the keyword 'member id'. No checksum exists, so keyword proximity is what limits false positives."

  regex                  = "\\b[A-Z]{3}[0-9]{9}\\b"
  keywords               = ["member id"]
  maximum_match_distance = 40

  depends_on = [aws_macie2_account.this]
}
