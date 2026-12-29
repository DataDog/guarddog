include "exfiltration-services.meta"

rule threat_network_exfiltration
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects URLs to suspicious domains often used for exfiltration or C2"
        identifies = "threat.network.outbound"
        severity = "high"
        mitre_tactics = "exfiltration"
        specificity = "medium"
        sophistication = "medium"
        evidence_helpers = "exfiltration_services"

        max_hits = 5
        path_include = "*.py,*.pyx,*.pyi,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go,*.rb,*.gemspec,*.rs"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // A paste endpoint needs a token join; a bare endpoint alone is not
        // specific enough to distinguish exfiltration from legitimate use.
        $dpaste_com = "dpaste.com" nocase
        $dpaste_org = "dpaste.org" nocase

        // Literal bearer/API tokens hardcoded next to collection code: an
        // attacker-owned paste or webhook account needs its credential baked in
        $bearer_literal = /['"]Bearer\s+[A-Za-z0-9_\-]{8,}['"]/
        $token_assign = /(api[_-]?key|token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]/ nocase

        // Communication platforms (when used for exfil)
        $comm1 = "api.telegram.org" nocase
        $comm2 = "discord.com/api/webhooks" nocase

        // Suspicious TLDs; trailing boundary requires the TLD to end the host
        $tld1 = /https?:\/\/[^\s\/]+\.(xyz|tk|ml|ga|cf|gq)([\/:?#"'\s)]|$)/
        $tld2 = /https?:\/\/[^\s\/]+\.(pw|top|club|bid|icu)([\/:?#"'\s)]|$)/
        $tld3 = /https?:\/\/[^\s\/]+\.(zip|stream|link|quest)([\/:?#"'\s)]|$)/

        // Direct IP addresses in URLs, restricted to public addresses. The
        // exclusion of loopback/private ranges (0/8, 10/8, 127/8, 169.254/16,
        // 172.16-31, 192.168/16) is baked into the regex so it applies per
        // match: a private URL elsewhere in the file cannot suppress a real
        // public-IP C2 endpoint. First two octets gate the private ranges;
        // remaining octets are any valid 0-255.
        $ip = /https?:\/\/(([1-9]|1[1-9]|[2-9][0-9]|1[01][0-9]|12[0-6]|12[89]|1[3-5][0-9]|16[0-8]|17[01]|17[3-9]|18[0-9]|19[01]|19[3-9]|2[0-4][0-9]|25[0-5])\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])|169\.(25[0-3]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9]|255)|172\.([0-9]|1[0-5]|3[2-9]|[4-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5])|192\.([0-9]|[1-9][0-9]|1[0-5][0-9]|16[0-7]|169|17[0-9]|18[0-9]|19[0-9]|2[0-4][0-9]|25[0-5]))\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])/

    condition:
        exfiltration_services or any of ($comm*, $tld*) or
        $ip or
        // hardcoded paste endpoint joined with an embedded literal token
        (any of ($dpaste_com, $dpaste_org) and
            ($bearer_literal or $token_assign))
}
