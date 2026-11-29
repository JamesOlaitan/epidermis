#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
demo_dir="$(mktemp -d)"
server_pid=""

# cleanup removes this demo's temporary resources.
cleanup() {
  if [[ -n "$server_pid" ]]; then
    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
  fi
  rm -rf "$demo_dir"
}
trap cleanup EXIT

for tool in jq curl openssl; do command -v "$tool" >/dev/null; done
test -x "$repo_root/target/trust-api"
test -x "$repo_root/target/release/examples/approval_fixture"

export EPIDERMIS_API_TOKEN="$(openssl rand -hex 32)"
export EPIDERMIS_ADMIN_TOKEN="$(openssl rand -hex 32)"
jq '.registry.valid_until = ((now | floor) + 600)' "$repo_root/services/config.example.json" > "$demo_dir/config.json"
"$repo_root/target/trust-api" -config "$demo_dir/config.json" \
  -bridge "$repo_root/target/release/epidermis-service-bridge" \
  -state "$demo_dir/state.json" -listen 127.0.0.1:18081 > "$demo_dir/server.log" 2>&1 &
server_pid=$!
base_url="http://127.0.0.1:18081"

for attempt in {1..100}; do
  kill -0 "$server_pid" 2>/dev/null || { cat "$demo_dir/server.log"; exit 1; }
  if curl -fs "$base_url/healthz" >/dev/null; then break; fi
  sleep 0.1
done

curl -fsS "$base_url/v1/challenges" \
  -H "Authorization: Bearer $EPIDERMIS_API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @- > "$demo_dir/challenge.json" <<'JSON'
{"policy_id":"treasury-transfer","action":{"kind":"bank.transfer","fields":[["amount_minor","2500000000"],["currency","USD"],["destination_account","US123456789"],["source_account","US987654321"]]}}
JSON

jq '.challenge' "$demo_dir/challenge.json" | "$repo_root/target/release/examples/approval_fixture" > "$demo_dir/approvals.json"
jq '{revision:0,valid_until:((now|floor)+600),issuers:.issuers,revoked:[]}' "$demo_dir/approvals.json" > "$demo_dir/registry.json"
curl -fsS -X PUT "$base_url/v1/admin/registry" \
  -H "Authorization: Bearer $EPIDERMIS_ADMIN_TOKEN" -H "Content-Type: application/json" \
  --data-binary @"$demo_dir/registry.json" >/dev/null
jq --slurpfile challenge "$demo_dir/challenge.json" \
  '{challenge_id:$challenge[0].id,presentations:.presentations}' "$demo_dir/approvals.json" > "$demo_dir/verification.json"

curl -fsS "$base_url/v1/verifications" \
  -H "Authorization: Bearer $EPIDERMIS_API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @"$demo_dir/verification.json"

http_status="$(curl -sS -o "$demo_dir/replay.json" -w '%{http_code}' "$base_url/v1/verifications" \
  -H "Authorization: Bearer $EPIDERMIS_API_TOKEN" -H "Content-Type: application/json" \
  --data-binary @"$demo_dir/verification.json")"
test "$http_status" = "409"
cat "$demo_dir/replay.json"
