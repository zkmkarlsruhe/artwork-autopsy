;; PHP network primitives + fork + backtick shell-out — LOCATION only. Structural predicates only
;; (#any-of?/#eq?); the regex match-predicate is BANNED. The Python layer resolves the URL host and
;; URL-gates the ambiguous funcs (file_get_contents/fopen/get_headers are network ONLY with an http
;; argument). This folds the old regex `script_behavior` PHP net/exec view into the codesem PHP
;; analyzer set; the exec family (exec/shell_exec/system/…) already lives in `exec_sinks.scm`.

;; network client funcs — curl_*/fsockopen/stream_socket_client are unconditionally network; the
;; file_get_contents/fopen/get_headers group is URL-gated in Python (they also read local files).
(function_call_expression
  function: (name) @net_fn
  (#any-of? @net_fn
    "curl_init" "curl_exec" "curl_setopt" "fsockopen" "pfsockopen" "stream_socket_client"
    "file_get_contents" "fopen" "get_headers" "readfile")) @net_call

;; pcntl_fork() — a process fork (a fork inside a loop is a FORK BOMB; the loop test is a Python
;; ancestor walk, exactly as the Perl `fork` rule does).
(function_call_expression
  function: (name) @fork_fn
  (#eq? @fork_fn "pcntl_fork")) @fork_call

;; a backtick command `` `cmd` `` — PHP's shell-exec operator (its own node, not a function call, so
;; `exec_sinks.scm` does not see it).
(shell_command_expression) @backtick
