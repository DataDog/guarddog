rule threat_filesystem_tool_shim
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects a fake build-tool shim in a CI job: an executable file named go/git written into a tool directory whose path is then appended to GITHUB_PATH, so later build steps run the attacker's wrapper"
        identifies = "threat.filesystem.write.executable"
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
        // a tool named go/git as a file name, including joined paths
        // ("go", filepath.Join(cacheDir, "go"))
        $go_tool_name = /['"][^'"]*\b(go|git)['"]/
        // executable mode on the shim write
        $go_exec_mode = /\b0?o?7[0-7]{2}\b/
        // the shim is written by a real write call
        $go_shim_write = /os\.(WriteFile|OpenFile|Create)\s*\(/
        // tool/cache directory the shim is planted in
        $go_tool_dir = /GOCACHE|\.cache\/|UserCacheDir|\.config\/|go-build|\bbin\b/
        // the append itself: a write/print to the PATH file carrying the
        // directory (not a bare "PATH" substring, which the GITHUB_PATH
        // target already contains)
        $go_path_append = /(Fprint(ln|f)?|WriteString)\s*\([^)]*(Dir|dir|Bin|bin|Cache|cache|Path|path)\w*/

        // the job-environment PATH file this is aimed at (declared here so the
        // PATH-only hijack - the classic form - fires on its own)
        $go_gh_path = /['"][^'"]*GITHUB_PATH['"]/
        $go_gh_path_split = /['"][^'"]*GITHUB['"]\s*,\s*['"][^'"]*_PATH['"]/

    condition:
        ecosystem == "go" and
        $go_tool_name and
        $go_exec_mode and
        $go_shim_write and
        $go_tool_dir and
        $go_path_append and
        any of ($go_gh_path, $go_gh_path_split)
}
