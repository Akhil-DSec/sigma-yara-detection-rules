rule Webshell_Common
{
    meta:
        author = "Akhil Reddy"
        date = "2026-12-09"
        description = "Detects common web shell patterns: dynamic code execution from request input, encoded payloads, and OS command execution"
        mitre_attack = "T1505.003"
        severity = "high"

    strings:
        $eval_post = "eval($_POST" ascii nocase
        $eval_request = "eval($_REQUEST" ascii nocase
        $eval_get = "eval($_GET" ascii nocase
        $b64_decode = "base64_decode($_" ascii nocase
        $shell_exec = "shell_exec" ascii nocase
        $passthru = "passthru" ascii nocase
        $cmd_exe = "cmd.exe" ascii nocase
        $dotnet_proc = "System.Diagnostics.Process" ascii nocase
        $request_form = "Request.Form" ascii nocase
        $create_func = "create_function" ascii nocase

    condition:
        2 of them
}
