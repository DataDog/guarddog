rule capability_network_outbound
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects network request capabilities (HTTP, sockets, etc.)"
        identifies = "capability.network.outbound"
        severity = "low"
        specificity = "low"
        sophistication = "low"

        max_hits = 1
        path_include = "*.py,*.pyx,*.pyi,*.pth,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go,*.rb,*.gemspec,*.rs"
    strings:
        // Python - HTTP
        $py_requests = /requests\.(get|post|put|delete|head|patch)/
        $py_urllib = /urllib\.request\.(urlopen|urlretrieve|Request)/
        $py_http = /http\.client\.(HTTPConnection|HTTPSConnection)/
        $py_socket = /socket\.socket\([^)]*SOCK_STREAM/

        // Python - DNS
        $py_getaddrinfo = /socket\.getaddrinfo\s*\(/
        $py_gethostbyname = /socket\.gethostbyname/
        $py_gethostbyaddr = /socket\.gethostbyaddr/
        $py_dns_resolver = /dns\.resolver/

        // JavaScript/TypeScript - HTTP
        $js_fetch = /\bfetch\s*\(/
        $js_axios = /axios\.(get|post|put|delete|patch)/
        $js_http = /require\s*\(\s*['"`](node:)?https?['"`]\s*\)/
        $js_request = /\brequire\s*\(\s*['"]request['"]\s*\)/

        // JavaScript/TypeScript - DNS
        $js_dns_require = /require\s*\(\s*['"`](node:)?dns['"`]\s*\)/
        $js_dns_lookup = /\.(lookup|resolve4|resolve6|resolveMx|resolveTxt|resolveNs|resolveCname|resolveSrv|resolvePtr|resolveSoa|resolveNaptr)\s*\(/
        $js_dns_resolve = /\bresolve\s*\(/
        $js_dns_import = /import\s+.*\s+from\s+['"](node:)?dns['"]/

        // Go - HTTP. A client, request or dialer value is only outbound traffic
        // once its own send method is called; the method names alone are too
        // generic (sync.Once.Do), so each counts only alongside its value.
        $go_http = /http\.(Get|Post|Head|Do)\s*\(/
        $go_client = /&?http\.Client\{|http\.DefaultClient\b/
        $go_new_request = /http\.NewRequest(WithContext)?\s*\(/
        $go_http_send = /\.(Do|Get|Post|PostForm|Head)\s*\(/
        $go_dial_method = /\.Dial(Context)?\s*\(/

        // Go - raw sockets
        $go_dial = /net\.Dial\s*\(/
        $go_dial_timeout = /net\.DialTimeout\s*\(/
        $go_dialer = /net\.Dialer\s*\{/
        // TLS and WebSocket connections open their own sockets, so they never
        // pass through net.Dial at the call site
        $go_tls_dial = /tls\.Dial(WithDialer)?\s*\(/
        $go_websocket_dial = /websocket\.(DefaultDialer\.)?Dial(Context)?\s*\(/

        // Go - DNS
        $go_lookup = /net\.(LookupHost|LookupIP|LookupAddr|LookupCNAME|LookupMX|LookupNS|LookupTXT)\s*\(/

        // Rust - HTTP and sockets
        $rs_reqwest_get = /\breqwest\s*::\s*(blocking\s*::\s*)?get\s*\(/
        $rs_reqwest_client = /\breqwest\s*::\s*(blocking\s*::\s*)?Client\s*::\s*new\s*\(/
        $rs_tcp_connect = /\bTcpStream\s*::\s*connect\s*\(/
        $rs_udp_connect = /\bUdpSocket\s*::\s*connect\s*\(/

        // Ruby - HTTP libraries (Net::HTTP)
        $rb_net_http_get = /\bNet\s*::\s*HTTP\s*\.\s*get\s*\(/ nocase
        $rb_net_http_post = /\bNet\s*::\s*HTTP\s*\.\s*post\s*\(/ nocase
        $rb_net_http_start = /\bNet\s*::\s*HTTP\s*\.\s*start\s*\(/ nocase
        $rb_net_http_new = /\bNet\s*::\s*HTTP\s*\.\s*new\s*\(/ nocase

        // Ruby - URI and OpenURI
        $rb_uri_open = /\bURI\s*\.\s*open\s*\(/ nocase
        $rb_openuri = /\bOpenURI\s*\.\s*open_uri\s*\(/ nocase

        // Ruby - HTTParty
        $rb_httparty_get = /\bHTTParty\s*\.\s*get\s*\(/ nocase
        $rb_httparty_post = /\bHTTParty\s*\.\s*post\s*\(/ nocase

        // Ruby - Faraday
        $rb_faraday_get = /\bFaraday\s*\.\s*get\s*\(/ nocase
        $rb_faraday_post = /\bFaraday\s*\.\s*post\s*\(/ nocase

        // Ruby - RestClient
        $rb_restclient_get = /\bRestClient\s*\.\s*get\s*\(/ nocase
        $rb_restclient_post = /\bRestClient\s*\.\s*post\s*\(/ nocase

        // Ruby - Socket connections
        $rb_tcpsocket_new = /\bTCPSocket\s*\.\s*new\s*\(/ nocase
        $rb_tcpsocket_open = /\bTCPSocket\s*\.\s*open\s*\(/ nocase
        $rb_udpsocket_new = /\bUDPSocket\s*\.\s*new\s*\(/ nocase
        $rb_udpsocket_open = /\bUDPSocket\s*\.\s*open\s*\(/ nocase
        $rb_socket_tcp = /\bSocket\s*\.\s*tcp\s*\(/ nocase

    condition:
        // Each language's patterns only run on that language's files. Go call
        // syntax stays scoped to Go modules, and Python/JS/Ruby/Rust patterns
        // (e.g. a bare `fetch(`) would misfire on Go identifiers. Non-Go files are
        // always scanned with their own arms, so a helper script shipped inside a
        // Go module is still covered and a Go-looking substring cannot hide it.
        (not (filename matches /\.go$/) and any of ($js_*, $py_*, $rb_*, $rs_*)) or
        (
            ecosystem == "go" and filename matches /\.go$/ and
            (
                any of ($go_http, $go_dial, $go_dial_timeout, $go_lookup,
                        $go_tls_dial, $go_websocket_dial) or
                (($go_client or $go_new_request) and $go_http_send) or
                ($go_dialer and $go_dial_method)
            )
        )
}
