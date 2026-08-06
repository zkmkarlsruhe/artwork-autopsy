;; C# process-spawn sites — LOCATION only. Structural predicates only (#eq?/#any-of?); regex banned.
;; Python resolves the argument to a command string + decides whether it names a script/binary (ref).

;; Process.Start(...) — the direct spawn
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @proc_obj
    name: (identifier) @proc_meth)
  (#eq? @proc_obj "Process")
  (#eq? @proc_meth "Start")) @exec_call

;; new ProcessStartInfo(...) — a configured spawn
(object_creation_expression
  type: (identifier) @psi_type
  (#eq? @psi_type "ProcessStartInfo")) @exec_new

;; x.FileName = "..." — the binary a ProcessStartInfo runs
(assignment_expression
  left: (member_access_expression
    name: (identifier) @fn_prop)
  right: (_) @fn_val
  (#eq? @fn_prop "FileName")) @exec_assign
