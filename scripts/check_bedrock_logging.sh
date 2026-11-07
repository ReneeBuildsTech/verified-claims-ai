#!/bin/bash
# Refuse to continue if this Region already has a Bedrock model invocation logging
# configuration. The configuration is account-wide per Region and
# PutModelInvocationLoggingConfiguration replaces it, so Terraform must never be the
# thing that silently overwrites one it did not create.
#
# Run by terraform_data.logging_guard (stacks/ai/bedrock_logging.tf) before the
# configuration is created. Prints no configuration contents, only the verdict.
# Needs AWS_REGION; uses the aws CLI and python (-I -B) already required by this repo.
set -euo pipefail

: "${AWS_REGION:?AWS_REGION must be set}"

out=$(aws bedrock get-model-invocation-logging-configuration --region "$AWS_REGION" --output json)

if [ -z "$out" ] || printf '%s' "$out" | python -I -B -c '
import json, sys
d = json.load(sys.stdin)
sys.exit(0 if not d.get("loggingConfig") else 1)
'; then
    echo "check_bedrock_logging: no existing invocation logging configuration in ${AWS_REGION}; safe to create."
    exit 0
fi

echo "check_bedrock_logging: an invocation logging configuration already exists in ${AWS_REGION}." >&2
echo "check_bedrock_logging: refusing to replace it. Review it with" >&2
echo "  aws bedrock get-model-invocation-logging-configuration --region ${AWS_REGION}" >&2
echo "then either keep enable_invocation_logging=false or import it into state first." >&2
exit 1
