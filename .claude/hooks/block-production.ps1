# DS-930 PreToolUse Hook (Windows PowerShell 5.1): Block production-mutating and dangerous commands.
# Exit code 2 blocks the tool call and returns stderr as feedback.
$ErrorActionPreference = 'Stop'

$rawInput = [Console]::In.ReadToEnd()
$cmd = $rawInput

try {
    $parsed = $rawInput | ConvertFrom-Json
    if ($parsed -and $parsed.tool_input -and $parsed.tool_input.command) {
        $cmd = [string]$parsed.tool_input.command
    }
} catch {
    $cmd = $rawInput
}

$lower = $cmd.ToLowerInvariant()

$blockedPatterns = @(
    'git push',
    'git reset --hard',
    'terraform apply',
    'terraform destroy',
    'kubectl apply',
    'kubectl delete',
    'kubectl scale',
    'helm upgrade',
    'helm uninstall',
    'aws s3 rm',
    'aws rds delete',
    'gcloud.*delete',
    'az.*delete',
    'drop table',
    'drop database',
    'truncate table',
    'prod\.env',
    '\.env\.production',
    'docker push',
    'fly deploy',
    'vercel --prod',
    'firebase deploy'
)

foreach ($pattern in $blockedPatterns) {
    if ($lower -match $pattern) {
        [Console]::Error.WriteLine("DS-930 BLOCK: Command matched forbidden production/destructive pattern: '$pattern'.")
        [Console]::Error.WriteLine("Run production, deploy, or destructive commands manually after human review.")
        exit 2
    }
}

exit 0
