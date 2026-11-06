# External access analyzer (account zone of trust).
resource "aws_accessanalyzer_analyzer" "external" {
  analyzer_name = "${var.project}-external"
  type          = "ACCOUNT"
}
