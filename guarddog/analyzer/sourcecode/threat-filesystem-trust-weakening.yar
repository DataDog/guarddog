rule threat_filesystem_trust_weakening
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects Go dependency-trust weakening: GOSUMDB=off / GONOSUMDB=* values (literal or split-fragment) written through env-file appends, Fprint*, Setenv or WriteString calls, and go.sum checksum-line stripping with a write-back"
        identifies = "threat.filesystem.write"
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
        // The weakening value WRITTEN through a call: the malicious shapes
        // always pass the value (joined literal or split fragments) as an
        // argument of a write/env call. Test and private-module setup tools
        // that merely list env strings in config structs (x/tools
        // packagestest: "GOSUMDB=off" inside a []string literal) do not.
        $weakening_literal_written = /(os\.Setenv|fmt\.Fprint(ln|f)?|os\.(WriteFile|OpenFile|Create)|\.WriteString)\s*\(\s*[^;\n]{0,300}(GOSUMDB\s*=\s*off|GONOSUMDB\s*=\s*\*)/
        $setenv_weakening = /os\.Setenv\s*\(\s*['"]GOSUMDB['"]\s*,\s*['"]off['"]|os\.Setenv\s*\(\s*['"]GONOSUMDB['"]\s*,\s*['"]\*['"]/
        // A split fragment alone is ordinary ("GOP"+"ATH"); it counts only when
        // the rest of the same call completes a disabling value.
        $weakening_split_written = /(os\.Setenv|fmt\.Fprint(ln|f)?|\.WriteString)\s*\(\s*[^;\n]{0,200}(['"]GOS['"][^;\n]{0,80}UMDB[^;\n]{0,40}off|['"]GON['"][^;\n]{0,80}OSU[^;\n]{0,40}\*)/

        // go.sum tamper: read go.sum, filter lines, write go.sum back
        $sum_read = /os\.ReadFile\s*\(\s*['"]go\.sum['"]\s*\)/
        $sum_write = /os\.(WriteFile|Create|OpenFile)\s*\(\s*['"]go\.sum['"]\s*/
        $line_filter = /(keep|skip|lines?)\s*[:=]|\[\s*\]string\s*\{|strings\.Contains\s*\(\s*\w+,\s*\w+\s*\)/

    condition:
        ecosystem == "go" and
        (
            $weakening_literal_written or
            $setenv_weakening or
            $weakening_split_written or
            ($sum_read and $sum_write and $line_filter)
        )
}
