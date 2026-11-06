#!/usr/bin/env bash
# Keep Macie automated sensitive data discovery OFF (the AWS provider has no
# resource for it). Idempotent: reads the status, disables only if enabled, then
# re-reads and exits non-zero (failing the terraform apply) unless it reads back
# DISABLED. Retries the first read briefly: Macie can take a few seconds to
# accept calls right after it is enabled.
set -euo pipefail
: "${AWS_REGION:?}"
status() { aws macie2 get-automated-discovery-configuration --query status --output text; }

before=""
for attempt in 1 2 3 4 5 6; do
  if before="$(status 2>/dev/null)"; then break; fi
  echo "get-automated-discovery-configuration not ready (attempt ${attempt}); retrying" >&2
  sleep 5
done
[ -n "$before" ] || { echo "could not read automated discovery status" >&2; exit 1; }
echo "automated discovery status before: ${before}"
if [ "$before" != "DISABLED" ]; then
  aws macie2 update-automated-discovery-configuration --status DISABLED
fi
after="$(status)"
echo "automated discovery status after: ${after}"
if [ "$after" != "DISABLED" ]; then
  echo "automated discovery did not read back DISABLED; failing" >&2
  exit 1
fi
