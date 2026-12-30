rule threat_runtime_self_propagation
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects worm/self-propagating behavior: package code that rewrites its own manifest and programmatically publishes copies to a package registry to spread"
        identifies = "threat.runtime.self-propagation"
        severity = "high"
        mitre_tactics = "lateral-movement"
        specificity = "high"
        sophistication = "low"

        max_hits = 1
        path_include = "*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"

    strings:
        // Programmatically invoking a registry publish from package code
        // (npm/yarn/pnpm) -- a publish is a developer/CI action, not something
        // a package does to itself at runtime unless it is propagating.
        $publish = /['"`]\s*(npm|yarn|pnpm)\s+publish/ nocase

        // Rewriting its own manifest to clone itself under a new identity.
        $write_manifest = /\b(writeFile(Sync)?|writeJson(Sync)?|outputJson(Sync)?)\s*\(\s*['"`][^'"`]*package(-lock)?\.json/ nocase

        // Process-execution capability used to drive the publish.
        $cp_require = /require\s*\(\s*['"`](node:)?child_process['"`]\s*\)/
        $cp_exec = /\bexec(Sync|File|FileSync)?\s*\(/
        $cp_spawn = /\bspawn(Sync)?\s*\(/

        // Go: rewrite own go.mod/go.sum plus a credential-backed git
        // commit/tag/push publish lifecycle. The git verb may be passed as a
        // separate variable, so exec and the git verb are joined rather
        // than pinned as adjacent literal arguments (less overfit).
        $go_write_manifest = /os\.(WriteFile|OpenFile)\s*\(\s*['"]go\.(mod|sum)['"]/
        $go_exec_spawn = /exec\.Command(Context)?\s*\(/
        // the git binary must be present: a bare "push"/"tag" literal is
        // common in unrelated code (docker push, queue.Push, metric names)
        $go_git_bin = /['"]git['"]/
        $go_git_verb = /['"](commit|tag|push)['"]/
        $go_publish_cred = /GITHUB_TOKEN|GIT_[A-Z_]*TOKEN|\.git-credentials|\.netrc/

    condition:
        $publish
        and $write_manifest
        and any of ($cp_require, $cp_exec, $cp_spawn)
        or (ecosystem == "go" and
            $go_write_manifest and $go_exec_spawn and $go_git_bin and $go_git_verb
            and $go_publish_cred)
}
