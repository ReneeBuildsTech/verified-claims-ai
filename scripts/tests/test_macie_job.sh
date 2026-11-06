#!/usr/bin/env bash
# Offline tests for scripts/macie_job.sh using fake_aws.py.
#   scripts/tests/test_macie_job.sh            (needs python3 with `jmespath`)
#   PYTHON=/path/to/venv/bin/python SCRIPT=/path/to/macie_job.sh scripts/tests/test_macie_job.sh
# The fake's list response has NO tags field; describe has tags (as the real API).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${SCRIPT:-$HERE/../macie_job.sh}"
PYTHON="${PYTHON:-python3}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/bin"
printf '#!/usr/bin/env bash\nexec "%s" "%s/fake_aws.py" "$@"\n' "$PYTHON" "$HERE" > "$WORK/bin/aws"
chmod +x "$WORK/bin/aws"

fail=0
check() { # name, condition-exit-code
  if [ "$2" -eq 0 ]; then echo "  ok   $1"; else echo "  FAIL $1"; fail=1; fi
}
job() { # id status stack  -> JSON describe record
  printf '{"jobId":"%s","name":"scan","jobStatus":"%s","jobType":"ONE_TIME","createdAt":"2026-11-06T00:00:00Z","tags":{"stack":"%s","project":"p"},"managedDataIdentifierSelector":"ALL","samplingPercentage":100}' "$1" "$2" "$3"
}
run() { # action, state-json  (sets OUT, RC; resets LOG)
  echo "{\"jobs\":{$2}}" > "$WORK/state.json"; : > "$WORK/log"
  OUT="$(FAKE_STATE="$WORK/state.json" FAKE_LOG="$WORK/log" PATH="$WORK/bin:$PATH" \
    ACTION="$1" JOB_NAME=scan RAW_BUCKET=r ACCOUNT_ID=1 AWS_REGION=us-east-1 \
    TAG_STACK=ai TAG_PROJECT=p CLIENT_TOKEN=tok SSM_PARAM=/p/job-id "$SCRIPT" 2>&1)"; RC=$?
}
calls() { grep -c -- "$1" "$WORK/log"; }

echo "(a) existing RUNNING stack=ai job is found and reused, not duplicated"
run create "\"A\":$(job A RUNNING ai)"
check "exit 0" $RC
check "no create-classification-job call" $([ "$(calls create-classification-job)" = 0 ]; echo $?)
check "SSM written with the existing id A" $(grep -q -- "put-parameter --name /p/job-id --value A " "$WORK/log"; echo $?)
check "output says already exists" $(grep -q "job A already exists" <<<"$OUT"; echo $?)

echo "(b) cancel finds the RUNNING job and cancels it"
run cancel "\"A\":$(job A RUNNING ai)"
check "exit 0" $RC
check "update-classification-job --job-id A --job-status CANCELLED" $(grep -q -- "update-classification-job --job-id A --job-status CANCELLED" "$WORK/log"; echo $?)

echo "(c) same-name job with a different stack tag is ignored"
run create "\"X\":$(job X RUNNING other)"
check "exit 0" $RC
check "a new job is created (X was ignored)" $([ "$(calls create-classification-job)" = 1 ]; echo $?)
check "SSM written with NEWJOB, not X" $(grep -q -- "--value NEWJOB " "$WORK/log"; echo $?)
run cancel "\"X\":$(job X RUNNING other)"
check "cancel: other-stack job is not cancelled" $([ "$(calls update-classification-job)" = 0 ]; echo $?)
run cancel "\"A\":$(job A RUNNING ai),\"X\":$(job X RUNNING other)"
check "cancel: only A cancelled when both exist" $([ "$(calls update-classification-job)" = 1 ] && grep -q -- "--job-id A " "$WORK/log"; echo $?)

echo "(d) other cases"
run create "\"A\":$(job A COMPLETE ai)"
check "COMPLETE job reused, nothing created" $([ $RC = 0 ] && [ "$(calls create-classification-job)" = 0 ]; echo $?)
run cancel "\"A\":$(job A COMPLETE ai)"
check "cancel on COMPLETE is a no-op with exit 0" $([ $RC = 0 ] && [ "$(calls update-classification-job)" = 0 ]; echo $?)
run create "\"A\":$(job A RUNNING ai),\"B\":$(job B RUNNING ai)"
check "two stack=ai jobs: fails, creates nothing" $([ $RC != 0 ] && [ "$(calls create-classification-job)" = 0 ]; echo $?)
run create "\"A\":$(job A CANCELLED ai)"
check "only a CANCELLED job: a new one is created" $([ $RC = 0 ] && [ "$(calls create-classification-job)" = 1 ]; echo $?)
run create ""
check "no jobs: creates one with selector ALL and sampling 100" $([ $RC = 0 ] && grep -q -- "--managed-data-identifier-selector ALL" "$WORK/log" && grep -q -- "--sampling-percentage 100" "$WORK/log"; echo $?)

[ $fail -eq 0 ] && echo "ALL PASSED" || { echo "FAILURES"; exit 1; }
