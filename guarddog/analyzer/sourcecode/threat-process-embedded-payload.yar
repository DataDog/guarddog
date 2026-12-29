rule threat_process_embedded_payload
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects Go encrypted second stages: AES/GCM decryption joined with archive unpacking, hidden staging directories, or a go-run/exec launch chain"
        identifies = "threat.process.spawn"
        severity = "high"
        mitre_tactics = "defense-evasion"
        specificity = "high"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // decryption of a bundled/derived payload
        $go_gcm = /cipher\.NewGCM\s*\(/
        $go_aes = /aes\.NewCipher\s*\(/

        // archive unpacking of the staged payload
        $go_zip_open = /zip\.(OpenReader|NewReader)\s*\(/

        // launch / hidden-staging joins
        $go_exec = /exec\.Command(Context)?\s*\(/
        $go_run_arg = /['"]go['"]\s*,\s*['"]run['"]/
        $go_hidden_dir = /UserConfigDir|\.cache\/|\/tmp\/\./

    condition:
        ecosystem == "go" and
        ($go_gcm or $go_aes) and
        $go_zip_open and
        (
            ($go_exec and $go_run_arg) or
            ($go_exec and $go_hidden_dir)
        )
}
