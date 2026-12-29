rule capability_network_download
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects downloading files from network"
        identifies = "capability.network.download"
        severity = "low"
        specificity = "low"
        sophistication = "low"

        max_hits = 1
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go"
    strings:
        // Python - downloading
        $py_urlretrieve = /urllib\.request\.urlretrieve\s*\(/ nocase
        $py_urlopen = /urllib\.request\.urlopen\s*\(/ nocase
        $py_requests_get = /\brequests\.get\s*\(/ nocase
        $py_requests_download = /\brequests\.download\s*\(/ nocase
        $py_wget = /\bwget\.download\s*\(/ nocase

        // JavaScript/Node.js - downloading
        $js_https_get = /https?\.(get|request)\b\s*\(/ nocase
        $js_axios = /axios\.(get|download)\b\s*\(/ nocase
        $js_fetch = /\bfetch\s*\(/ nocase
        $js_node_fetch = "node-fetch" nocase
        $js_got = /\bgot\s*\(/ nocase

        // Go - HTTP transfers. A request object or the shared client is only a
        // download once something sends it, so those count only alongside a
        // transfer call.
        $go_http_verb = /http\.(Get|Post|PostForm|Head)\s*\(/
        $go_new_request = /http\.NewRequest(WithContext)?\s*\(/
        $go_default_client = /http\.DefaultClient\b/
        $go_transfer_call = /\.(Do|Get|Post|PostForm|Head)\s*\(/
        $go_helper_get = /\.Get\s*\(\s*['"]https?:\/\//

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
                any of ($go_http_verb, $go_helper_get) or
                (($go_new_request or $go_default_client) and $go_transfer_call)
            )
        )
}
