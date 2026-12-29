rule threat_filesystem_write_persistence
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects Go persistence writes: SSH authorized_keys appends carrying literal key material, startup/cron/service targets, and Git hook beacons (post-commit), each with real write context"
        identifies = "threat.filesystem.write"
        severity = "high"
        mitre_tactics = "persistence"
        specificity = "medium"
        sophistication = "low"

        max_hits = 3
        path_include = "*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"
    strings:
        // literal SSH public key material embedded in code: full form, or the
        // bare base64 body (a capture concealed the ssh- prefix but still
        // shipped the literal key body)
        $ssh_key_material = /ssh-(rsa|ed25519|dss|ecdsa)[a-z0-9-]*\s+[A-Za-z0-9+\/]{30,}/
        $ssh_key_body = /(AAAAB3NzaC1yc2E|AAAAC3NzaC1lZDI1NTE5|AAAAC3NzaC1kc3M)[A-Za-z0-9+\/]{20,}/

        // real write calls: the threat needs write context, not just a target
        $openfile_append = /os\.OpenFile\s*\([^)]*O_APPEND/
        $writefile = /os\.WriteFile\s*\(/

        // SSH persistence target
        $authorized_keys = /['"][^'"]*\.ssh\/authorized_keys['"]/ nocase

        // startup/cron/service persistence locations
        $cron_target = /['"][^'"]*\/etc\/cron[^'"]*['"]/ nocase
        $systemd_target = /['"][^'"]*systemd\/system[^'"]*['"]/ nocase
        $launchd_target = /['"][^'"]*LaunchAgents?\/[^'"]*['"]/ nocase

        // git hook beacon; the hook name may sit at the end of a quoted path
        // like ".git/hooks/post-merge"
        $git_hook = /['"][^'"]*\/(post-commit|pre-push|post-merge)['"]/
        $hook_dir = /\.git\/hooks|hooks\/['"]/

    condition:
        ecosystem == "go" and
        (
            // authorized_keys append with embedded key material (cleartext path)
            ($authorized_keys and ($openfile_append or $writefile) and
                ($ssh_key_material or $ssh_key_body)) or
            // concealed target: literal key body joined with an append write
            // (a capture hid the path behind XOR tables but still shipped the
            // key body as a literal)
            ($ssh_key_body and $openfile_append) or
            // git hook file written with a beacon payload
            ($git_hook and $hook_dir and ($openfile_append or $writefile)) or
            // startup/cron/service persistence, restricted to append-mode
            // writes (extending an existing startup config): the corpus has no
            // authentic cron/service sample and create-mode variants are
            // FP-heavy pending benign-corpus tuning
            (any of ($cron_target, $systemd_target, $launchd_target) and
                $openfile_append)
        )
}
