rule threat_filesystem_destruction
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects destructive operations (recursive deletion, wiping)"
        identifies = "threat.filesystem.destruction"
        severity = "high"
        mitre_tactics = "impact"
        specificity = "high"
        sophistication = "medium"
        max_hits = 3
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"

    strings:
        // Recursive/dangerous deletions
        $dangerous_rm = /rm\s+-rf\s+\// nocase
        $dangerous_rmtree_root = /rmtree\s*\(\s*['"]\/[^'"]*['"]/ nocase
        $py_rmtree_home = /rmtree\s*\(\s*['"]~/ nocase
        $py_rmtree_user = /rmtree\s*\(\s*os\.path\.expanduser/ nocase

        // Wiping specific important directories. The 'rm' must be a whole
        // word close to the quoted path: an unbounded 'rm.*' also matched
        // substrings like 'terminated' in minified bundles followed by a
        // '/home' string hundreds of bytes away (pdf.js Emscripten runtime,
        // issue #903).
        $wipe_home = /\brm\b.{0,40}['"]\/home[\/'"]/ nocase
        $wipe_users = /\brm\b.{0,40}['"]\/Users[\/'"]/ nocase
        $wipe_root = /\brm\b.{0,40}['"]\/['"]\s*$/ nocase

        // Disk wiping utilities
        $dd_zero = "dd if=/dev/zero" nocase
        $dd_random = "dd if=/dev/urandom" nocase
        $shred = "shred -" nocase

        // Node.js - recursive deletion of a hardcoded root/absolute path
        $js_rimraf_root = /rimraf\s*\(\s*['"]\/[^'"]*['"]/ nocase


        // Go: destructive device writes and root-path recursive deletion.
        // A device path by itself is inventory (disk tools list them); it is
        // destructive only when opened or written for output.
        $go_dev_path = /['"][^'"]*\/dev\/(sd|nvme|hd|disk|mmcblk)[a-z0-9]*['"]/
        $go_dev_write_direct = /os\.(WriteFile|Create|OpenFile)\s*\(\s*[^;\n]{0,40}\/dev\/(sd|nvme|hd|disk|mmcblk)/
        $go_open_for_write = /os\.OpenFile\s*\([^;\n]{0,200}O_(WRONLY|RDWR)/
        // dd is only destructive with a block device as its output
        $go_dd = /['"]dd['"]\s*,[^;\n]{0,200}['"]of=\/dev\/(sd|nvme|hd|disk|mmcblk|['"]\s*\+)/
        $go_rmroot = /os\.RemoveAll\s*\(\s*['"]?\/(etc|usr|var|home|root|opt|bin|sbin|lib)?['"]?\s*\)/

    condition:
        any of ($dangerous_rm, $dangerous_rmtree_root, $py_rmtree_home,
                $py_rmtree_user, $js_rimraf_root, $wipe_home, $wipe_users,
                $wipe_root, $dd_zero, $dd_random, $shred) or
        // Go device/recursive-destruction arms are scoped to Go: quoted
        // device paths and root-path deletion are legitimate in tooling for
        // other ecosystems. Each arm stands alone (a device wipe and a
        // recursive root delete are independent destructive shapes).
        (
            ecosystem == "go" and
            (
                $go_dev_write_direct or
                ($go_dev_path and $go_open_for_write) or
                $go_dd or
                $go_rmroot
            )
        )
}
