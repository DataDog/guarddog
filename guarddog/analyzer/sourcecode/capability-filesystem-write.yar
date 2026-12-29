rule capability_filesystem_write
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects filesystem write capabilities (file writes, appends, directory creation)"
        identifies = "capability.filesystem.write"
        severity = "low"
        specificity = "low"
        sophistication = "low"

        max_hits = 1
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go,*.rb,*.gemspec"
    strings:
        // Python - write-capable opens and path writes
        $py_open_write = /open\([^)]*['"][wa]/
        $py_path_write = /Path\([^)]*\)\.write_(text|bytes)\s*\(/
        $py_mkdir = /os\.(makedirs|mkdir)\s*\(/

        // JavaScript/Node.js
        $js_write = /fs\.(writeFile|writeFileSync|appendFile|appendFileSync)\s*\(/
        $js_mkdir = /fs\.(mkdir|mkdirSync)\s*\(/

        // Go - write calls (modern and legacy stdlib, plus script-helper chains
        // such as bitfield/script's Echo(...).AppendFile(...))
        $go_writefile = /os\.WriteFile\s*\(/
        $go_writefile_legacy = /ioutil\.WriteFile\s*\(/
        $go_create = /os\.Create\s*\(/
        $go_openfile = /os\.OpenFile\s*\(/
        $go_mkdir = /os\.(Mkdir|MkdirAll)\s*\(/
        $go_append_helper = /\.AppendFile\s*\(/

        // Ruby
        $rb_file_write = /File\.(write|append)\s*\(/ nocase
        $rb_open_write = /File\.open\([^)]*['"][wa]/ nocase
        $rb_mkdir = /Dir\.(mkdir|mkdir_p)\s*\(/ nocase

    condition:
        // Each language's patterns only run on that language's files. Go call
        // syntax stays scoped to Go modules, and Python/JS/Ruby/Rust patterns
        // (e.g. a bare `fetch(`) would misfire on Go identifiers. Non-Go files are
        // always scanned with their own arms, so a helper script shipped inside a
        // Go module is still covered and a Go-looking substring cannot hide it.
        (not (filename matches /\.go$/) and any of ($js_*, $py_*, $rb_*)) or
        (
            ecosystem == "go" and filename matches /\.go$/ and
            (
                any of ($go_*)
            )
        )
}
