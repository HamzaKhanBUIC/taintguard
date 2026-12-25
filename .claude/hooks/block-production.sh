#!/usr/bin/env bash
# DS-930 PreToolUse Hook: Block production-mutating and dangerous commands.
# Exit code 2 tells Claude Code to block the tool call and return stderr as feedback.
set -euo pipefail

PAYLOAD="$(cat)"

# Extract command text using python3 if available, otherwise fallback to raw payload.
CMD=""
if command -v python3 >/dev/null 2>&1; then
  CMD="$(python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    ti = data.get("tool_input", {}) or {}
    print(ti.get("command", ""))
except Exception:
    print("")
' <<< "${PAYLOAD}")"
fi
if [ -z "${CMD}" ]; then
  CMD="${PAYLOAD}"
fi

LOWER_CMD="$(printf '%s' "${CMD}" | tr '[:upper:]' '[:lower:]')"

BLOCKED_PATTERNS=(
  'git push'
  'git reset --hard'
  'terraform apply'
  'terraform destroy'
  'kubectl apply'
  'kubectl delete'
  'kubectl scale'
  'helm upgrade'
  'helm uninstall'
  'aws s3 rm'
  'aws rds delete'
  'gcloud.*delete'
  'az.*delete'
  'drop table'
  'drop database'
  'truncate table'
  'prod\.env'
  '\.env\.production'
  'docker push'
  'fly deploy'
  'vercel --prod'
  'firebase deploy'
)

for PATTERN in "${BLOCKED_PATTERNS[@]}"; do
  if printf '%s' "${LOWER_CMD}" | grep -Eq "${PATTERN}"; then
    echo "DS-930 BLOCK: Command matched forbidden production/destructive pattern: '${PATTERN}'." >&2
    echo "Run production, deploy, or destructive commands manually after human review." >&2
    exit 2
  fi
done

exit 0
