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
jobx() { # id status name token  -> describe record with a name and client token (stack=ai)
  printf '{"jobId":"%s","name":"%s","clientToken":"%s","jobStatus":"%s","jobType":"ONE_TIME","createdAt":"2026-11-06T00:00:00Z","tags":{"stack":"ai","project":"p"},"managedDataIdentifierSelector":"ALL","samplingPercentage":100}' "$1" "$3" "$4" "$2"
}
# run action jobs-json [extra-state-json-members]   (sets OUT, RC; resets LOG)
# Per-test overrides go in the environment: CLIENT_TOKEN, JOB_NAME, JOB_NAME_OVERRIDE,
# CUSTOM_IDENTIFIER_IDS, BASELINE_SSM_PARAM (default /p/baseline).
run() {
  echo "{\"jobs\":{$2}${3:+,$3}}" > "$WORK/state.json"; : > "$WORK/log"
  OUT="$(FAKE_STATE="$WORK/state.json" FAKE_LOG="$WORK/log" PATH="$WORK/bin:$PATH" \
    ACTION="$1" JOB_NAME="${JOB_NAME-scan}" RAW_BUCKET=r ACCOUNT_ID=1 AWS_REGION=us-east-1 \
    TAG_STACK=ai TAG_PROJECT=p CLIENT_TOKEN="${CLIENT_TOKEN:-tok}" SSM_PARAM=/p/job-id \
    BASELINE_SSM_PARAM="${BASELINE_SSM_PARAM-/p/baseline}" "$SCRIPT" 2>&1)"; RC=$?
}
ssmval() { "$PYTHON" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("ssm",{}).get(sys.argv[2],"<unset>"))' "$WORK/state.json" "$1"; }
before() { # line number in LOG of the first call matching $1 (empty if none)
  grep -n -- "$1" "$WORK/log" | head -1 | cut -d: -f1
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

echo "(e) job-name override"
run create "\"A\":$(job A RUNNING ai)"
JOB_NAME_OVERRIDE=scan2 run create "\"A\":$(job A RUNNING ai)"
check "override: exit 0" $RC
check "override: existing job named scan is not reused; new job created with --name scan2" $([ "$(calls create-classification-job)" = 1 ] && grep -q -- "--name scan2 " "$WORK/log"; echo $?)
JOB_NAME= JOB_NAME_OVERRIDE=scan2 run create ""
check "override alone (JOB_NAME empty) is enough" $([ $RC = 0 ] && grep -q -- "--name scan2 " "$WORK/log"; echo $?)
JOB_NAME= run create ""
check "neither JOB_NAME nor override: fails, creates nothing" $([ $RC != 0 ] && [ "$(calls create-classification-job)" = 0 ]; echo $?)
JOB_NAME_OVERRIDE=scan2 run cancel "\"A\":$(job A RUNNING ai)"
check "cancel honors the override too (job named scan is left alone)" $([ "$(calls update-classification-job)" = 0 ]; echo $?)

echo "(f) custom data identifiers"
CUSTOM_IDENTIFIER_IDS=cdi1,cdi2 run create ""
check "ids passed to create-classification-job" $([ $RC = 0 ] && grep -q -- "--custom-data-identifier-ids cdi1 cdi2" "$WORK/log"; echo $?)
check "SSM registered after the read-back matched" $([ "$(ssmval /p/job-id)" = NEWJOB ]; echo $?)
run create ""
check "no ids requested: no --custom-data-identifier-ids flag" $([ $RC = 0 ] && ! grep -q -- "custom-data-identifier-ids" "$WORK/log"; echo $?)
CUSTOM_IDENTIFIER_IDS=cdi1,cdi2 run create "\"A\":$(job A COMPLETE ai)"
check "reused job lacking the requested ids: fails, SSM untouched" $([ $RC != 0 ] && [ "$(ssmval /p/job-id)" = "<unset>" ]; echo $?)

echo "(g) client token uniqueness (Macie answers a reused token with the EARLIER job)"
OLD="\"J1\":$(jobx J1 COMPLETE scan-old tok)"
SSM1='"ssm":{"/p/job-id":"J1"}'
CLIENT_TOKEN=tok CUSTOM_IDENTIFIER_IDS=cdi1 run create "$OLD" "$SSM1"
check "reused token: fails" $([ $RC != 0 ]; echo $?)
check "reused token: error names the token problem" $(grep -q "client token reused" <<<"$OUT"; echo $?)
check "reused token: SSM still J1, no baseline written, nothing cancelled" $([ "$(ssmval /p/job-id)" = J1 ] && [ "$(ssmval /p/baseline)" = "<unset>" ] && [ "$(calls update-classification-job)" = 0 ]; echo $?)
CLIENT_TOKEN=tok2 CUSTOM_IDENTIFIER_IDS=cdi1 run create "$OLD" "$SSM1"
check "distinct token: new job created and registered" $([ $RC = 0 ] && [ "$(calls create-classification-job)" = 1 ] && [ "$(ssmval /p/job-id)" = NEWJOB ]; echo $?)
check "distinct token: the create call carried tok2" $(grep -q -- "--client-token tok2" "$WORK/log"; echo $?)

echo "(h) baseline of the previous job ID"
CUSTOM_IDENTIFIER_IDS=cdi1 CLIENT_TOKEN=tok2 run create "$OLD" "$SSM1"
check "previous id J1 recorded in the baseline parameter" $([ "$(ssmval /p/baseline)" = J1 ]; echo $?)
check "baseline written before the job parameter is overwritten" $([ -n "$(before 'put-parameter --name /p/baseline')" ] && [ "$(before 'put-parameter --name /p/baseline')" -lt "$(before 'put-parameter --name /p/job-id')" ]; echo $?)
check "baseline written without --overwrite" $(grep -- "put-parameter --name /p/baseline" "$WORK/log" | grep -qv -- "--overwrite"; echo $?)
CUSTOM_IDENTIFIER_IDS=cdi1 CLIENT_TOKEN=tok2 run create "$OLD" "\"ssm\":{\"/p/job-id\":\"PLACEHOLDER-NOT-SET\"}"
check "placeholder in SSM: no baseline written" $([ $RC = 0 ] && [ "$(ssmval /p/baseline)" = "<unset>" ] && [ "$(ssmval /p/job-id)" = NEWJOB ]; echo $?)
CUSTOM_IDENTIFIER_IDS=cdi1 CLIENT_TOKEN=tok2 run create "$OLD" "\"ssm\":{\"/p/job-id\":\"J1\",\"/p/baseline\":\"J0\"}"
check "baseline already holds a different id: fails, job parameter untouched, baseline kept" $([ $RC != 0 ] && [ "$(ssmval /p/job-id)" = J1 ] && [ "$(ssmval /p/baseline)" = J0 ]; echo $?)
CUSTOM_IDENTIFIER_IDS=cdi1 CLIENT_TOKEN=tok2 run create "$OLD" "\"ssm\":{\"/p/job-id\":\"J1\",\"/p/baseline\":\"J1\"}"
check "baseline already equal to the previous id: proceeds" $([ $RC = 0 ] && [ "$(ssmval /p/job-id)" = NEWJOB ] && [ "$(ssmval /p/baseline)" = J1 ]; echo $?)
BASELINE_SSM_PARAM= CUSTOM_IDENTIFIER_IDS=cdi1 CLIENT_TOKEN=tok2 run create "$OLD" "$SSM1"
check "no BASELINE_SSM_PARAM: fails before creating anything" $([ $RC != 0 ] && [ "$(calls create-classification-job)" = 0 ]; echo $?)

echo "(i) automated discovery guard"
run create "" '"automatedDiscovery":{"status":"ENABLED"}'
check "ENABLED: disabled, read back, then the job is created" $([ $RC = 0 ] && [ "$(calls update-automated-discovery-configuration)" = 1 ] && [ "$(calls create-classification-job)" = 1 ]; echo $?)
check "disable happens before create-classification-job" $([ "$(before update-automated-discovery-configuration)" -lt "$(before create-classification-job)" ]; echo $?)
run create "" '"automatedDiscovery":{"status":"DISABLED"}'
check "already DISABLED: no update call, job created" $([ $RC = 0 ] && [ "$(calls update-automated-discovery-configuration)" = 0 ] && [ "$(calls create-classification-job)" = 1 ]; echo $?)
run create "" '"automatedDiscovery":{"status":"ENABLED","stuck":true}'
check "will not read back DISABLED: fails, no job created, SSM untouched" $([ $RC != 0 ] && [ "$(calls create-classification-job)" = 0 ] && [ "$(ssmval /p/job-id)" = "<unset>" ]; echo $?)
run create "\"A\":$(job A COMPLETE ai)" '"automatedDiscovery":{"status":"ENABLED","stuck":true}'
check "guard also applies when an existing job would be reused" $([ $RC != 0 ] && [ "$(ssmval /p/job-id)" = "<unset>" ]; echo $?)

[ $fail -eq 0 ] && echo "ALL PASSED" || { echo "FAILURES"; exit 1; }
