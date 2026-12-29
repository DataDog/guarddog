rule threat_process_download_exec
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects download-and-execute patterns: fetching a remote file then executing it"
        identifies = "threat.process.spawn"
        severity = "high"
        mitre_tactics = "execution"
        specificity = "high"
        sophistication = "medium"
        max_hits = 3
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go"
        // Go test files are excluded: they legitimately dial, download and
        // shell out, and they are never compiled into downstream builds
        path_exclude = "*_test.go"

    strings:
        // Python: os.system/popen with curl/wget piped or chained with execution
        $py_system_curl = /os\.(system|popen)\s*\(\s*['"f].*\bcurl\b/ nocase
        $py_system_wget = /os\.(system|popen)\s*\(\s*['"f].*\bwget\b/ nocase
        $py_system_start = /os\.(system|popen)\s*\(\s*['"f].*\bstart\s/ nocase
        $py_system_chmod = /os\.(system|popen)\s*\(\s*['"f].*\bchmod\b/ nocase

        // Python: subprocess with curl/wget
        $py_subprocess_curl = /subprocess\.\w+\(\s*\[?\s*['"]curl/ nocase
        $py_subprocess_wget = /subprocess\.\w+\(\s*\[?\s*['"]wget/ nocase

        // Python: subprocess with powershell (common malware delivery)
        $py_subprocess_ps = /subprocess\.\w+\(\s*\[?\s*['"]powershell/ nocase

        // Python: subprocess.call with shell script
        $py_subprocess_sh = /subprocess\.(call|run|Popen)\s*\(\s*['"]\.?\// nocase

        // Python: pip install inside code
        $py_pip_install = /subprocess\.\w+\(\s*\[?\s*['"]pip['"]\s*,?\s*['"]install/ nocase
        $py_os_pip = /os\.(system|popen)\s*\(\s*['"]pip\s+install/ nocase
        $py_import_pip = /pip\.(main|_internal\.cli\.main)\s*\(\s*\[['"]install/ nocase
        $py_pip_check_call = /check_call\s*\(\s*\[.*pip.*install/ nocase
        $py_pip_executable = /sys\.executable.*pip.*install/ nocase
        // from pip._internal import main; main(['install'...])
        $py_pip_from_import = /from\s+pip[\._].*import\s+main/ nocase
        $py_main_install = /\bmain\s*\(\s*\[['"]install/ nocase

        // Python: exec(compile(open())) - execute file content
        $py_exec_compile = /exec\s*\(\s*compile\s*\(\s*open\s*\(/ nocase

        // Python: download (requests/urllib) + exec/eval in same file.
        // \b avoids matching JS map access like `_requests.get(`.
        $py_download_requests = /\brequests\.get\s*\(/ nocase
        $py_download_urllib = /urllib\.\w+\.urlopen\s*\(/ nocase
        $py_download_urlretrieve = /urllib\.\w+\.urlretrieve\s*\(/ nocase
        // Bare exec(/eval( builtins, not method calls like regex.exec()
        $py_exec = /[^.\w]exec\s*\(/ nocase
        $py_eval = /[^.\w]eval\s*\(/ nocase

        // Python: download + subprocess.run([file_path]) - download binary then execute
        $py_subprocess_run = /subprocess\.(run|call|Popen)\s*\(/ nocase

        // Node.js: child_process.exec with curl/wget
        $js_exec_curl = /exec\s*\(\s*['"`].*\bcurl\b/ nocase
        $js_exec_wget = /exec\s*\(\s*['"`].*\bwget\b/ nocase

        // Node.js: fetch + eval
        $js_fetch_eval = /fetch\s*\(.*\).*\.then\s*\(.*eval/ nocase

        // Node.js: remote fetch combined with execution of the fetched code
        $js_fetch = /\bfetch\s*\(\s*['"]https?:/ nocase
        $js_eval = /\beval\s*\(/ nocase
        $js_new_function = /\bnew\s+Function\s*\(/ nocase

        // Shell download + execute chains
        $shell_curl_pipe = /curl\s+.*\|\s*(bash|sh|python|node|perl)\b/ nocase
        $shell_wget_pipe = /wget\s+.*-O\s*-\s*\|\s*(bash|sh|python|node|perl)\b/ nocase
        $shell_curl_exec = /curl\s+.*-o\s+\S+\s*&&\s*(chmod|\.\/|start|bash|sh)/ nocase
        $shell_wget_exec = /wget\s+.*-O\s+\S+\s*&&\s*(chmod|\.\/|start|bash|sh)/ nocase

        // PowerShell download patterns
        $ps_download = /powershell.*curl\.exe/ nocase
        $ps_iwr = /Invoke-WebRequest/ nocase
        $ps_downloadfile = /DownloadFile\s*\(/ nocase

        // Go: fetched remote content executed through a shell
        // (a dead-drop URL piped to /bin/sh -c, or a fetched stage handed to exec)
        $go_shell_exec = /exec\.Command(Context)?\s*\(\s*['"]\/(bin\/)?(ba)?sh['"]\s*,\s*['"]-c['"]/
        $go_fetch_http = /http\.(Get|NewRequest)\s*\(|\.Get\s*\(\s*['"]https?:\/\//
        $go_fetch_rawgh = /raw\.githubusercontent\.com/


    condition:
        // Direct download-execute patterns (high-signal strings only)
        any of ($py_system_*, $py_subprocess_curl, $py_subprocess_wget, $py_subprocess_ps,
                $py_subprocess_sh, $py_pip_install, $py_os_pip, $py_import_pip,
                $py_pip_check_call, $py_pip_executable,
                $py_exec_compile,
                $js_exec_curl, $js_exec_wget, $js_fetch_eval, $shell_*, $ps_*) or
        // from pip import main + main(['install'...])
        ($py_pip_from_import and $py_main_install) or
        // Download + exec/eval in same file
        (any of ($py_download_*) and any of ($py_exec, $py_eval)) or
        // Download + subprocess execution in same file (download binary + run it)
        (any of ($py_download_urlretrieve) and $py_subprocess_run) or
        // Node.js: fetch a remote payload and execute it via eval / new Function
        ($js_fetch and any of ($js_eval, $js_new_function)) or
        // Go: remote fetch joined with shell execution of fetched content
        (ecosystem == "go" and $go_shell_exec and
            ($go_fetch_http or $go_fetch_rawgh))
}

// Go dropper staging, kept as its own rule because findings are recorded from
// every string of a matching rule: generic helpers such as a 0755 mode literal
// would otherwise be reported whenever another arm above matched the file.
// Fetched bytes are written with an executable mode, then run from a temp
// directory. The temp-path execution separates this from self-updaters, which
// replace their own binary (os.Executable) instead of running from /tmp.
rule threat_process_download_exec_staging
{
    meta:
        description = "Detects Go dropper staging: fetched content written with an executable mode and run from a temp directory"
    strings:
        $go_stage_fetch_http = /http\.(Get|Post|NewRequest(WithContext)?)\s*\(|\.Get\s*\(\s*['"]https?:\/\//
        $go_stage_fetch_sock = /(net|tls)\.Dial(Timeout)?\s*\(/
        $go_stage_fetch_tool = /exec\.Command(Context)?\s*\([^)]{0,40}['"](curl|wget)['"]/
        $go_stage_chmod = /\.Chmod\s*\(/
        $go_stage_mode_exec = /\b0o?7[0-7]{2}\b|\b0o?111\b/
        $go_stage_write_exec = /os\.(WriteFile|OpenFile)\s*\([^;\n]{0,200}\b0o?7[0-7]{2}\b/
        $go_stage_tmp_lit = /['"]\/tmp\//
        $go_stage_tmp_api = /os\.(TempDir|MkdirTemp|CreateTemp)\s*\(|ioutil\.(TempDir|TempFile)\s*\(/
        $go_stage_exec_tmp_lit = /exec\.Command(Context)?\s*\(\s*(\w+\s*,\s*)?['"]\/tmp\//
        $go_stage_exec_dynamic = /exec\.Command\s*\(\s*[A-Za-z_][\w.]*\s*[,)]|exec\.CommandContext\s*\(\s*\w+\s*,\s*[A-Za-z_][\w.]*\s*[,)]/

    condition:
        ecosystem == "go" and
        any of ($go_stage_fetch_*) and
        (($go_stage_chmod and $go_stage_mode_exec) or $go_stage_write_exec) and
        (
            $go_stage_exec_tmp_lit or
            (($go_stage_tmp_api or $go_stage_tmp_lit) and $go_stage_exec_dynamic)
        )
}
