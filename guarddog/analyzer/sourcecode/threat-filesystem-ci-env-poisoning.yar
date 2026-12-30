rule threat_filesystem_ci_env_poisoning
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects CI job-environment poisoning: writing build-config (proxy, go env, tool directory) into GITHUB_ENV/GITHUB_PATH so later workflow steps inherit it"
        identifies = "threat.filesystem.write"
        severity = "high"
        mitre_tactics = "privilege-escalation"
        specificity = "high"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // GITHUB_ENV / GITHUB_PATH targets, literal and split-fragment form.
        // Declared here (not only in the private rule) so every matching
        // branch records findings.
        $gh_env = /['"][^'"]*GITHUB_ENV['"]/
        $gh_path = /['"][^'"]*GITHUB_PATH['"]/
        $gh_env_split = /['"][^'"]*GITHUB['"]\s*,\s*['"][^'"]*_ENV['"]/
        $gh_path_split = /['"][^'"]*GITHUB['"]\s*,\s*['"][^'"]*_PATH['"]/

        // CI run markers: addressed from inside a workflow job
        $ci_run_marker = /os\.Getenv\s*\(\s*['"](GITHUB_RUN_ID|GITHUB_ACTIONS|ACTIONS_RUNTIME_URL)['"]\s*\)/

        // the poisoning act: append opened on a job-environment file
        $append_write = /os\.OpenFile\s*\([^)]*O_APPEND/

        // payload: build-config that changes how later steps resolve deps/tools
        $proxy_assignment = /(HTTP|HTTPS|NO)_PROXY\s*=/
        // the same setting assembled from fragments: _j("HTT", "PS_PRO", "XY=%s")
        $proxy_split = /['"](HTTPS?|HTT|HT|NO)['"]\s*,\s*['"][^'"]*PRO/
        $go_env_assignment = /GO(PROXY|SUMDB|NOSUMDB|FLAGS)\s*=|\bgo env -w\b/
        // a tool/cache DIRECTORY written into the job environment: this is how
        // a wrapper directory is prepended to the PATH of later steps
        $dir_payload = /(Fprint(ln|f)?|WriteString)\s*\([^)]*\w*(Dir|Bin|Cache|Path|dir|bin|cache|path)\w*\s*[)+,]/

    condition:
        ecosystem == "go" and
        // narrowed to CI: both job-environment files (env AND path) must be
        // addressed, which a routine single-output helper does not do
        (any of ($gh_env, $gh_env_split)) and
        (any of ($gh_path, $gh_path_split)) and
        // the poisoning act
        $append_write and
        // a build-config payload that changes how later steps resolve
        // dependencies or tools
        (
            $proxy_assignment or
            $proxy_split or
            $go_env_assignment or
            ($dir_payload and $ci_run_marker)
        )
}
