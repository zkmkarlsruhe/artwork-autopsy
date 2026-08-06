; Input surface — LOCATION only; STRUCTURAL `#eq?` on the variable/handle/function name (no regex).
;
;  * `@ARGV` — the args array (an `array` whose name is `ARGV`);
;  * `$ARGV[0]` — a subscript into the args array (a `container_variable` named `ARGV`);
;  * `<STDIN>` — a readline from the standard-input handle;
;  * `param("x")` — the CGI query-parameter accessor.
;
; `use CGI;` (the other input signal) is located by `uses.scm`. regex match-predicates are banned (structural predicates only).
(array
  (varname) @argv_name
  (#eq? @argv_name "ARGV")) @argv

(container_variable
  (varname) @argv_el_name
  (#eq? @argv_el_name "ARGV")) @argv_el

(readline_expression
  (filehandle) @stdin_fh
  (#eq? @stdin_fh "STDIN")) @stdin

(function_call_expression
  function: (function) @param_fn
  (#eq? @param_fn "param")) @param

; the bare no-paren form `param "name"` parses as `ambiguous_function_call_expression`.
(ambiguous_function_call_expression
  function: (function) @param_fn
  (#eq? @param_fn "param")) @param
