include "hooks.meta"

rule capability_process_hooks
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects install hooks that can execute code during package installation"
        identifies = "capability.process.hooks"
        severity = "low"
        specificity = "low"
        sophistication = "low"
        evidence_helpers = "has_npm_hook,has_python_hook,has_ruby_hook"

        max_hits = 1
        // root-level manifests must match too: a "*/package.json"-only
        // pattern never selects the package.json of a real npm package
        path_include = "package.json,*/package.json,setup.py,*/setup.py,*.gemspec"
    strings:
        // Additional hook shapes supplement the shared helper patterns.
        // npm lifecycle hooks
        $npm_preinstall = /"(pre|post)?install"[\s]*:[\s]*"[^"]+/ nocase
        // Python setup.py cmdclass override
        $py_cmdclass = /cmdclass\s*=\s*\{[^}]*['"](install|develop|egg_info)['"]\s*:/ nocase
        // RubyGems install hooks
        $rb_gem_hook = /\bGem\s*(::\s*Installer\s*)?\.\s*(pre|post)_(install|uninstall)\b/ nocase

    condition:
        has_npm_hook or has_python_hook or has_ruby_hook or any of them
}
