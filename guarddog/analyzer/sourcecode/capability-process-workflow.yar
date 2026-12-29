rule capability_process_workflow
{
    meta:
        author = "GuardDog Team, Datadog"
        description = "Detects CI workflow run steps shipped inside a package archive (the archive's workflow executes in repository CI; package builds never run it)"
        identifies = "capability.process.workflow"
        severity = "low"
        specificity = "low"
        sophistication = "low"

        max_hits = 1
        path_include = "*.github/workflows/*.yml,*.github/workflows/*.yaml"
    strings:
        // Workflow run-step structure: actual run steps (`run:` blocks)
        // executing commands in repository CI
        $runs_on = /runs-on\s*:/
        $run_step = /\n\s*run\s*:/
        $step_name = /\s+name\s*:/
        $uses_action = /uses\s*:\s*[\w.\/-]+@/

    condition:
        any of them
}
