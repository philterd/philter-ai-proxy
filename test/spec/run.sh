#!/bin/bash
# Checks that what the proxy forwards matches OpenAI's and Anthropic's own OpenAPI specs. Each spec is served by
# Steady (@stdy/cli, the version Anthropic's Python SDK tests with; OpenAI's SDK tests with its own fork of it),
# which answers 400 to a request the spec does not allow. The proxy is run from its jar, so build it first: ./mvnw -B package -DskipTests
#
#   test/spec/run.sh
#
# Needs Java 25, Node, curl, and Python 3 with PyYAML. Nothing here reaches a real provider.
set -euo pipefail
cd "$(dirname "$0")"
HERE="$(pwd)"
JAR="${JAR:-$HERE/../../target/philter-ai-proxy.jar}"

# The specs, pinned to a commit of each SDK repository and checked by SHA-256. Raise them deliberately.
OPENAI_COMMIT=43b6ff60b2751dcb25167d6b010e603d31b9b5b0
OPENAI_SHA256=a238eb9b400dbace86663f53dff1b16270f37c702e7fed9e6100f066d1959823
ANTHROPIC_COMMIT=002aeffc6647e6980d34c7107f71862017fd30ff
ANTHROPIC_SHA256=e42b5f657a8b34e6e02f54fc011cea4ff07d9a6bbef56137f84c4178650bd1fe

export OPENAI_PORT=4010 ANTHROPIC_PORT=4011 PROXY_PORT=18080 MANAGEMENT_PORT=19090

[ -f "$JAR" ] || { echo "No proxy jar at $JAR. Build it with ./mvnw -B package -DskipTests." >&2; exit 1; }

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]}"; do kill "$pid" 2> /dev/null || true; done
  # Wait for them to stop, so a run straight after this one finds the ports free.
  for pid in "${PIDS[@]}"; do wait "$pid" 2> /dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

fetch() {
  local url="$1" out="$2" sha="$3"
  curl -sfL --retry 3 -o "$out" "$url"
  echo "$sha  $out" | sha256sum -c --quiet - || { echo "Unexpected SHA-256 for $url" >&2; exit 1; }
}

echo "==> Fetching the specs"
fetch "https://raw.githubusercontent.com/openai/openai-python/$OPENAI_COMMIT/api_reference/openapi.transformed.yml" \
  "$WORK/openai.yml" "$OPENAI_SHA256"
fetch "https://raw.githubusercontent.com/anthropics/anthropic-sdk-python/$ANTHROPIC_COMMIT/scripts/mock-spec.json.gz" \
  "$WORK/anthropic.json.gz" "$ANTHROPIC_SHA256"
gunzip -c "$WORK/anthropic.json.gz" > "$WORK/anthropic.json"
# OpenAI's spec puts /v1 in its server URL, not its paths; the proxy forwards the full path.
python3 -I prefix_paths.py "$WORK/openai.yml" "$WORK/openai-v1.yml" /v1

echo "==> Installing Steady (versions and hashes from package-lock.json, no install scripts)"
cp package.json package-lock.json "$WORK/"
(cd "$WORK" && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)
STEADY="$WORK/node_modules/.bin/steady"

wait_for() {
  local url="$1" name="$2"
  for _ in $(seq 1 120); do
    curl -sf "$url" > /dev/null 2>&1 && return 0
    sleep 1
  done
  echo "$name did not start." >&2
  return 1
}

start() {
  local name="$1"; shift
  "$@" > "$WORK/$name.log" 2>&1 &
  PIDS+=($!)
}

echo "==> Starting the mocks and the proxy"
# A request the spec does not allow is answered 400 (--reject-on-sdk-error is on by default).
start openai "$STEADY" --host 127.0.0.1 -p "$OPENAI_PORT" --log-level details --no-color "$WORK/openai-v1.yml"
start anthropic "$STEADY" --host 127.0.0.1 -p "$ANTHROPIC_PORT" --log-level details --no-color "$WORK/anthropic.json"
export SPEC_DATABASE="$WORK/proxy.db" SPEC_MODELS="$WORK/models"
mkdir -p "$SPEC_MODELS"
start proxy java -jar "$JAR" --spring.config.additional-location="file:$HERE/proxy.yaml"

if ! wait_for "http://127.0.0.1:$OPENAI_PORT/_x-steady/health" "The OpenAI mock" \
  || ! wait_for "http://127.0.0.1:$ANTHROPIC_PORT/_x-steady/health" "The Anthropic mock" \
  || ! wait_for "http://127.0.0.1:$PROXY_PORT/livez" "The proxy"; then
  tail -n 50 "$WORK"/*.log >&2
  exit 1
fi

echo "==> Sending requests"
if ! python3 -I requests.py; then
  echo "==> Mock and proxy logs" >&2
  tail -n 80 "$WORK"/*.log >&2
  exit 1
fi
