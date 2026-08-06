;; Lua shell-out sinks — LOCATION only. Structural predicates only (#eq?/#any-of?); regex BANNED.
;; Python resolves the argument to a command string, decides whether the first token names a script
;; (ref/argv_script), and cross-emits a network-call when the command drives a network tool (curl …).

;; os.execute("…") / os.spawn("…") — spawn a shell command.
(function_call
  name: (dot_index_expression
          table: (identifier) @sh_obj
          field: (identifier) @sh_field)
  (#eq? @sh_obj "os")
  (#any-of? @sh_field "execute" "spawn")) @sh_call

;; io.popen("…") — spawn a command and pipe its output.
(function_call
  name: (dot_index_expression
          table: (identifier) @sh_obj
          field: (identifier) @sh_field)
  (#eq? @sh_obj "io")
  (#eq? @sh_field "popen")) @sh_call
