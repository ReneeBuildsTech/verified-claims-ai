#!/usr/bin/env bash
# Refuse to continue if a sensitive data discovery results repository is already
# configured: PutClassificationExportConfiguration would overwrite it. If this
# fails, import the existing setting into state instead of recreating it:
#   terraform import aws_macie2_classification_export_configuration.this <id>   (see provider docs for the ID format)
set -euo pipefail
: "${AWS_REGION:?}"
existing="$(aws macie2 get-classification-export-configuration \
  --query 'configuration.s3Destination.bucketName' --output text)"
if [ -z "$existing" ] || [ "$existing" = "None" ]; then
  echo "no existing results repository configured; safe to create"
  exit 0
fi
echo "results repository already configured (bucket ${existing}); refusing to overwrite" >&2
exit 1
