#!/usr/bin/env bash
# Keep Macie automated sensitive data discovery OFF (the AWS provider has no
# resource for it). Idempotent: reads the status, disables only if enabled, then
# re-reads and fails unless it is DISABLED.
set -euo pipefail
: "${AWS_REGION:?}"
status() { aws macie2 get-automated-discovery-configuration --query status --output text; }
before="$(status)"
echo "automated discovery status before: ${before}"
if [ "$before" != "DISABLED" ]; then
  aws macie2 update-automated-discovery-configuration --status DISABLED
fi
after="$(status)"
echo "automated discovery status after: ${after}"
[ "$after" = "DISABLED" ]
