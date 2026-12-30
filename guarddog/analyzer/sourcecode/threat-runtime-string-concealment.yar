rule threat_runtime_string_concealment
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects string/constant concealment reaching an effectful sink: repeated index-table reconstruction and constant-to-string rebuilders feeding execution, network, or write operations"
        identifies = "threat.runtime.obfuscation"
        severity = "medium"
        mitre_tactics = "defense-evasion"
        specificity = "medium"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // repeated indexed table lookups concatenated into a command:
        // out := tbl[67] + tbl[32] + tbl[12] + ...
        $idx_concat = /(\w+\s*\[\s*\d+\s*\]\s*\+\s*){4,}/
        // an address rebuilt from plausible package constants:
        // strconv.Itoa(MaxMemSize) + strconv.Itoa(MaxIndex)
        $itoa_concat = /strconv\.Itoa\s*\(\s*\w+\s*\)\s*\+\s*strconv\.Itoa/
        $itoa_join = /strings\.Join\s*\([^)]*Itoa/

        // effectful sinks: the concealed string must reach something dangerous
        $go_exec = /exec\.Command(Context)?\s*\(/
        $go_net = /net\.Dial|http\.(Get|NewRequest)\s*\(|\.Get\s*\(\s*['"]https?:\/\//
        $go_write = /os\.(WriteFile|OpenFile)\s*\(/

    condition:
        ecosystem == "go" and
        ($idx_concat or $itoa_concat or $itoa_join) and
        ($go_exec or $go_net or $go_write)
}
