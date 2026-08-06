;; Java process-spawn sinks — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Python resolves the first string argument to a command + a ``.sh``/``.exe``/``.jar`` ref
;; (dataflow the query cannot do) so the linker welds the spawned script.

;; Runtime.getRuntime().exec(…)  — the method named ``exec`` (its Runtime object chain is read in
;; Python; naming it here is enough to locate the spawn).
(method_invocation
  name: (identifier) @exec_method
  (#eq? @exec_method "exec")) @exec_call

;; new ProcessBuilder(…)  — the modern spawn primitive.
(object_creation_expression
  type: (type_identifier) @pb_ctor
  (#eq? @pb_ctor "ProcessBuilder")) @pb_new
