;; Ruby process-spawn / shell-out sites — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. Python resolves the first string argument to a command + a
;; script/binary ref (``.sh``/``.rb``/…) so the linker welds the spawned script.

;; system(...) / exec(...) / spawn(...) — the bare Kernel spawn verbs (Python confirms receiver-less).
(call
  method: (identifier) @exec_bare_m
  (#any-of? @exec_bare_m "system" "exec" "spawn")) @exec_bare_call

;; Open3.capture2(...) / IO.popen(...) / Process.spawn(...) / ::Open3.pipeline(...) / … — a
;; constant / namespaced-constant receiver spawn (Python routes by the (leaf-constant, method) pair).
(call
  receiver: [(constant) (scope_resolution)] @exec_recv
  method: (identifier) @exec_recv_m) @exec_recv_call

;; `cmd` and %x(cmd) — command substitution (both parse to a ``subshell`` node).
(subshell) @subshell

;; open("|cmd") — Ruby's Kernel#open runs a shell pipeline when the path starts with ``|`` (Python
;; confirms the receiver-less shape + the leading pipe; a normal path is file-io, owned by file.scm).
(call
  method: (identifier) @exec_open_m
  arguments: (argument_list)
  (#eq? @exec_open_m "open")) @exec_open_call
