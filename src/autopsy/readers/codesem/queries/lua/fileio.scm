;; Lua local file-IO signals — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Presence = the work reads/writes local files; Python aggregates them.

;; io.open(...) / io.lines(...) — open a file / iterate its lines.
(function_call
  name: (dot_index_expression
          table: (identifier) @f_obj
          field: (identifier) @f_field)
  (#eq? @f_obj "io")
  (#any-of? @f_field "open" "lines")) @file_call

;; os.remove(...) / os.rename(...) / os.tmpname(...) — filesystem mutation.
(function_call
  name: (dot_index_expression
          table: (identifier) @f_obj
          field: (identifier) @f_field)
  (#eq? @f_obj "os")
  (#any-of? @f_field "remove" "rename" "tmpname")) @file_call
