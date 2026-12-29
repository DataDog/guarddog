rule threat_network_command_channel
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects raw network command channels in Go: TCP dial-read-execute loops and DNS TXT responses flowing into process execution"
        identifies = "threat.network.outbound"
        severity = "high"
        mitre_tactics = "command-and-control"
        specificity = "high"
        sophistication = "medium"

        max_hits = 3
        path_include = "*.go"
        // Go test files are not compiled into downstream builds and their
        // helpers legitimately dial and shell out; excluded from findings
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // process execution (both shapes end here)
        $go_exec = /exec\.Command(Context)?\s*\(/

        // DNS TXT C2: resolver lookup joined with execution in the same file
        $go_lookup_txt = /LookupTXT\s*\(/

        // raw-TCP command loop: dial + buffered read of THAT connection +
        // execute, inside a loop. The reader must be constructed from a
        // variable that was dialed, so an unrelated bufio scan + exec does
        // not qualify.
        $go_dial = /\.Dial\s*\(\s*['"]tcp['"]|net\.Dial\s*\(/
        $go_dialer = /net\.Dialer\{/
        $go_conn = /\w+\s*,?\s*\w*\s*:?=\s*(\w+\.)?Dial(Timeout)?\s*\(/
        $go_conn_bufio = /bufio\.(NewReader|NewScanner)\s*\(\s*\w+\s*\)/
        $go_read_loop = /for\s*\{/

    condition:
        ecosystem == "go" and
        (
            // DNS TXT record value handed to a command
            ($go_lookup_txt and $go_exec) or
            // Persistent dial -> read -> execute loop. The
            // reader must wrap the dialed connection and the read must be in
            // a loop, otherwise a dial + bufio + exec CLI matches benignly.
            (($go_dial or $go_dialer) and $go_conn and $go_conn_bufio and
                $go_read_loop and $go_exec)
        )
}
