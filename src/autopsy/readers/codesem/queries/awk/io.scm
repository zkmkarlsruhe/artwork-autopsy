; AWK file-I/O + input surface — LOCATION only. Structural predicates only; regex banned.
;
;  * `print … > "f"` / `printf … >> "f"` — output redirected to a file (a `redirected_io_statement`);
;  * `getline < "f"` — a line read FROM a file (a `getline_file`) — BOTH file-io and input;
;  * `getline var` — a line read from the default/piped input (a `getline_input`) — input;
;  * `$1` / `$0` — a field reference (an input read of the current record);
;  * `ARGV` — the argument-vector array (a bare `identifier`, kept by the Python name test).
(redirected_io_statement) @redir

(getline_file) @getline_file

(getline_input) @getline_input

(field_ref) @field

(identifier) @id
