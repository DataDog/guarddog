rule capability_filesystem_delete
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects file/directory deletion capabilities"
        identifies = "capability.filesystem.delete"
        severity = "low"
        specificity = "low"
        sophistication = "low"
        max_hits = 1
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go"

    strings:
        // Python - deletion
        $py_os_remove = "os.remove(" nocase
        $py_os_unlink = "os.unlink(" nocase
        $py_os_rmdir = "os.rmdir(" nocase
        $py_shutil_rmtree = "shutil.rmtree(" nocase
        $py_path_unlink = ".unlink(" nocase

        // Node.js - deletion
        $js_fs_rm = "fs.rm(" nocase
        $js_fs_rmSync = "fs.rmSync(" nocase
        $js_fs_unlink = "fs.unlink(" nocase
        $js_fs_unlinkSync = "fs.unlinkSync(" nocase
        $js_rimraf = "rimraf" nocase

        // Go - deletion
        $go_remove = /os\.Remove\s*\(/
        $go_remove_all = /os\.RemoveAll\s*\(/

    condition:
        // Each language's patterns only run on that language's files. Go call
        // syntax stays scoped to Go modules, and Python/JS/Ruby/Rust patterns
        // (e.g. a bare `fetch(`) would misfire on Go identifiers. Non-Go files are
        // always scanned with their own arms, so a helper script shipped inside a
        // Go module is still covered and a Go-looking substring cannot hide it.
        (not (filename matches /\.go$/) and any of ($js_*, $py_*)) or
        (
            ecosystem == "go" and filename matches /\.go$/ and
            (
                any of ($go_*)
            )
        )
}
