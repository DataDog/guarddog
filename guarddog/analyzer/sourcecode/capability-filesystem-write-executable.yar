rule capability_filesystem_write_executable
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects writing executable files or changing file permissions to executable"
        identifies = "capability.filesystem.write.executable"
        severity = "medium"
        specificity = "medium"
        sophistication = "low"

        max_hits = 1
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go"
    strings:
        // Python - chmod to executable
        $py_chmod_755 = "os.chmod(" nocase
        $py_stat_exec = "stat.S_IEXEC" nocase
        $py_stat_ixusr = "stat.S_IXUSR" nocase
        $py_chmod_octal = /os\.chmod\([^,]+,\s*0[oO][0-7]*[1357]/ nocase

        // Python - writing executable extensions
        $py_write_exe = /open\([^)]*\.exe/ nocase
        $py_write_dll = /open\([^)]*\.dll/ nocase
        $py_write_so = /open\([^)]*\.so/ nocase

        // JavaScript/Node.js - chmod call, joined with a mode literal in the
        // condition (a bare "0o755" is a mode value, not a capability)
        $js_chmod_755 = "fs.chmod(" nocase
        $js_chmodsync = "fs.chmodSync(" nocase
        $js_mode_exec = /0o7[0-7]{2}\b/

        // Go - a permission change OR a write call, joined with an
        // owner-executable mode. The mode is a separate string so
        // `mode := os.FileMode(0755); os.Chmod(p, mode)` still matches; the
        // call requirement keeps a bare mode literal from being a capability.
        $go_chmod_call = /\.Chmod\s*\(/
        $go_write_call = /os\.(WriteFile|OpenFile|Create)\s*\(/
        $go_exec_mode = /\b0?o?7[0-7]{2}\b/

    condition:
        any of ($py_chmod_755, $py_stat_exec, $py_stat_ixusr, $py_chmod_octal,
                $py_write_exe, $py_write_dll, $py_write_so) or
        // JS: chmod call joined with an executable mode literal
        (any of ($js_chmod_755, $js_chmodsync) and $js_mode_exec) or
        // Go: chmod-or-write call joined with an executable mode literal
        (ecosystem == "go" and
            ($go_chmod_call or $go_write_call) and $go_exec_mode)
}
