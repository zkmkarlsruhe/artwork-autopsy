;; Lua input sources — LOCATION only. Structural predicates only (#eq?/#any-of?); regex BANNED.
;; Presence = the work reads arguments / stdin. Python aggregates the distinct mechanisms into one
;; behaviour (the old Perl/Python-oriented regex scanner had no Lua input patterns at all).

;; arg[n] — the argv table access.
(bracket_index_expression
  table: (identifier) @arg_id
  (#eq? @arg_id "arg")) @in_arg

;; io.read(...) — read from the default input file.
(function_call
  name: (dot_index_expression
          table: (identifier) @in_obj
          field: (identifier) @in_field)
  (#eq? @in_obj "io")
  (#eq? @in_field "read")) @in_read

;; io.stdin — the standard-input file object (e.g. io.stdin:read()).
(dot_index_expression
  table: (identifier) @in_obj
  field: (identifier) @in_field
  (#eq? @in_obj "io")
  (#eq? @in_field "stdin")) @in_stdin
