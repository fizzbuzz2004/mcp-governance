#!/usr/bin/env bash
# Smoke test a locally running server. Usage: scripts/smoke.sh [base_url]
set -euo pipefail
BASE="${1:-http://127.0.0.1:8080}"
ACME="${MCP_ACME_API_KEY:?set MCP_ACME_API_KEY}"
GLOBEX="${MCP_GLOBEX_API_KEY:?set MCP_GLOBEX_API_KEY}"

pass=0; fail=0
check() { # check <name> <expected> <actual>
  if [[ "$2" == "$3" ]]; then echo "  ok   $1"; pass=$((pass+1));
  else echo "  FAIL $1 (expected $2, got $3)"; fail=$((fail+1)); fi
}

echo "== health =="
check "health 200" 200 "$(curl -s -o /dev/null -w '%{http_code}' "$BASE/health")"

echo "== auth =="
check "no auth -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/mcp" -d '{}')"
check "bad key -> 401" 401 "$(curl -s -o /dev/null -w '%{http_code}' -X POST "$BASE/mcp" \
  -H 'Authorization: Bearer nope' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}')"

echo "== protocol =="
resp=$(curl -s -D /tmp/h -X POST "$BASE/mcp" -H "Authorization: Bearer $ACME" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}')
sid=$(grep -i '^mcp-session-id:' /tmp/h | tr -d '\r' | cut -d' ' -f2)
check "initialize version" "2025-06-18" "$(jq -r .result.protocolVersion <<<"$resp")"
[[ -n "$sid" ]] && { echo "  ok   session header present"; pass=$((pass+1)); } || { echo "  FAIL no session header"; fail=$((fail+1)); }

check "ping" "{}" "$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACME" -H "Mcp-Session-Id: $sid" \
  -d '{"jsonrpc":"2.0","id":2,"method":"ping"}' | jq -c .result)"
check "unknown method" "-32601" "$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACME" -H "Mcp-Session-Id: $sid" \
  -d '{"jsonrpc":"2.0","id":3,"method":"nope"}' | jq -r .error.code)"

echo "== rbac =="
check "acme sees 4 tools" 4 "$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACME" -H "Mcp-Session-Id: $sid" \
  -d '{"jsonrpc":"2.0","id":4,"method":"tools/list"}' | jq '.result.tools|length')"
check "globex denied tenant_info" "-32003" "$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $GLOBEX" \
  -d '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"tenant_info","arguments":{}}}' | jq -r .error.code)"
check "echo works" "hi" "$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACME" -H "Mcp-Session-Id: $sid" \
  -d '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}' \
  | jq -r .result.structuredContent.echo)"

echo "== isolation =="
check "cross-tenant read blocked" "-32030" "$(curl -s -X POST "$BASE/mcp" -H "Authorization: Bearer $ACME" -H "Mcp-Session-Id: $sid" \
  -d '{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"tenant/globex/notes"}}' | jq -r .error.code)"

echo "== metrics =="
m=$(curl -s "$BASE/metrics")
check "metrics has requests" yes "$(grep -q '^mcp_requests_total' <<<"$m" && echo yes || echo no)"
check "metrics has errors" yes "$(grep -q '^mcp_errors_total' <<<"$m" && echo yes || echo no)"
check "metrics has audit" yes "$(grep -q '^mcp_audit_events_total' <<<"$m" && echo yes || echo no)"

echo
echo "passed: $pass  failed: $fail"
[[ $fail -eq 0 ]]
