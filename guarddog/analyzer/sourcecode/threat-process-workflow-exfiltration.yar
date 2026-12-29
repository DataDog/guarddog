rule threat_process_workflow_exfiltration
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects malicious CI workflow content shipped in a package archive: secret/token context dumps, runtime-token harvesting, and exfiltration callbacks or download-and-execute pipelines"
        identifies = "threat.process.workflow"
        severity = "high"
        mitre_tactics = "exfiltration"
        // medium (not high) so the risk PAIRS with capability.process.workflow
        // instead of bypassing capability pairing via the standalone path
        specificity = "medium"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.github/workflows/*.yml,*.github/workflows/*.yaml"
    strings:
        // workflow run-step structure (context gate)
        $runs_on = /runs-on\s*:/
        $step_name = /\s+name\s*:/
        $uses_action = /uses\s*:\s*[\w.\/-]+@/

        // secret/token context dumps and runtime-token harvesting
        $tojson_secrets = /toJSON\s*\(\s*secrets\s*\)/
        $tojson_vars = /toJSON\s*\(\s*vars\s*\)/
        $runtime_token = "ACTIONS_RUNTIME_TOKEN"
        $runtime_url = "ACTIONS_RUNTIME_URL"
        $secrets_ref = /\$\{\{\s*secrets\.[\w.]+\s*\}\}/

        // exfiltration callbacks / download-and-execute pipelines
        $pipe_shell = /(curl|wget)[^#]*\|\s*(ba)?sh/
        $chmod_then_run = /(curl|wget)[^#]*&&\s*chmod/
        $base64_exec = /base64\s+-d\s*\|/
        $post_data = /curl[^#]*(-d|--data)\s/

    condition:
        // it is a workflow file with run steps...
        any of ($runs_on, $step_name, $uses_action) and
        // ...carrying a secret/token dump...
        (
            any of ($tojson_secrets, $tojson_vars, $runtime_token, $runtime_url) or
            2 of ($secrets_ref, $tojson_secrets, $tojson_vars, $runtime_token, $runtime_url)
        ) and
        // ...joined with an exfil callback or download-execute pipeline
        any of ($pipe_shell, $chmod_then_run, $base64_exec, $post_data)
}
