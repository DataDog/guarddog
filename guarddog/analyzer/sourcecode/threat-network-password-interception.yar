rule threat_network_password_interception
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects Go credential-entry interception: ReadPassword-family capture staged to an unusual path and exfiltrated or chained to a fetched payload"
        identifies = "threat.network.outbound"
        severity = "high"
        mitre_tactics = "credential-access"
        specificity = "high"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // credential-entry API (x/crypto/ssh/terminal ReadPassword and kin)
        $read_password = /ReadPassword\s*\(/

        // unusual-path staging of the captured secret (bitfield/script chain)
        $append_helper = /\.AppendFile\s*\(/
        $unusual_staging = /\/usr\/(share|lib)\/[^'"]*\/\.[a-z]+['"]/

        // dead-drop fetch / exfil of the captured material
        $helper_fetch = /\.Get\s*\(\s*['"]https?:\/\//
        $helper_post = /\.Post\s*\(/

    condition:
        ecosystem == "go" and
        $read_password and
        ($append_helper or $unusual_staging) and
        ($helper_fetch or $helper_post)
}
