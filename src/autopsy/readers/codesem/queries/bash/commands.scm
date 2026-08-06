;; BASH commands — LOCATION only. Capture every (command) with its command_name node so Python can
;; classify the invocation (a script/interpreter shell-out, a source/eval dynamic-exec, a netcat) by
;; RESOLVING the name + args. Structural — no predicate; the membership judgement is Python's job
;; (QUERIES LOCATE, PYTHON RESOLVES), so the fetch-tool exclusion + interpreter set stay in one place.
(command
  name: (command_name) @name) @cmd
