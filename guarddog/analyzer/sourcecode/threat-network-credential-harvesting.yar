include "credential-paths.meta"

rule threat_network_credential_harvesting
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects Go credential harvesting: environment enumeration with keyword/charset filtering or multi-namespace credential reads (cleartext or XOR-obfuscated), joined with an outbound sink"
        identifies = "threat.network.outbound"
        severity = "high"
        mitre_tactics = "credential-access"
        specificity = "high"
        sophistication = "medium"
        evidence_helpers = "credential_paths"

        max_hits = 3
        path_include = "*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // env enumeration: for _, e := range os.Environ()
        $env_range = /range\s+os\.Environ\s*\(\)/
        // keyword filter: strings.Fields(filter) + strings.Contains(lower, kw)
        $env_filter_fields = /strings\.Fields\s*\(/
        $env_filter_contains = /strings\.Contains\s*\(\s*[^,)]+,\s*\w+\s*\)/
        // charset filter (adjacent form): strings.ContainsAny(lower, filter)
        $env_filter_containsany = /strings\.ContainsAny\s*\(/

        // outbound sink. Required by every branch: the harvested material must
        // leave the process, or this is a local read (a different threat).
        $exfil_sink = /http\.NewRequest\s*\(|\.Post\s*\(|net\.Dial|http\.Post\s*\(/

        // XOR decode loop over an attacker key: out[i] = b ^ key[i%len(key)]
        // (either operand may itself be indexed), or in-place variants
        $xor_assign_rhs = /\w+(\s*\[\s*\w+\s*\])?\s*=\s*\w+(\s*\[\s*\w+\s*\])?\s*\^\s*\w+\s*\[\s*\w+\s*%\s*len\s*\(/
        $xor_in_place = /\w+\s*\[\s*\w+\s*\]\s*\^=\s*\w+\s*\[/
        $xor_operand = /\w+(\s*\[\s*\w+\s*\])?\s*\^\s*\w+\s*\[\s*\w+\s*%\s*len\s*\(/

    condition:
        ecosystem == "go" and
        $exfil_sink and
        (
            // obfuscated harvest: XOR-decoded credential tables joined with
            // env enumeration or a charset filter over env names
            (any of ($xor_assign_rhs, $xor_in_place, $xor_operand) and
                ($env_range or $env_filter_containsany)) or
            // cleartext breadth: credential-namespace paths joined with env
            // enumeration
            (credential_paths and $env_range) or
            // keyword filter form: env enumeration + substring keyword filter
            ($env_range and $env_filter_contains and $env_filter_fields)
        )
}
