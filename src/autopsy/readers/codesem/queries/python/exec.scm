;; Python shell-out / process-spawn sites — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. Python resolves the command's first token + decides whether it names a
;; script/binary (ref/argv_script the causal linker welds), and confirms the os.* / subprocess.* verb.

;; os.system / os.popen / os.exec* (...) — object os, verb resolved in Python (system/popen/exec*)
(call
  function: (attribute
    object: (identifier) @exec_obj
    attribute: (identifier) @exec_meth)
  (#eq? @exec_obj "os")) @exec_call

;; subprocess.run / call / Popen / check_* (...) — object subprocess, verb resolved in Python
(call
  function: (attribute
    object: (identifier) @exec_obj
    attribute: (identifier) @exec_meth)
  (#eq? @exec_obj "subprocess")) @exec_call
