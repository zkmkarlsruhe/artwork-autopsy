;; Ruby local file-I/O sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Python routes by the (leaf-constant, method) pair (``File.*`` / a
;; read/write ``IO.*``) and confirms a bare ``open`` targets a local path (an ``open`` on an http URL
;; is a network reach, owned by net.scm).

;; File.open / File.read / IO.read / ::File.new / … — a constant / namespaced-constant file primitive.
(call
  receiver: [(constant) (scope_resolution)] @file_recv
  method: (identifier) @file_recv_m) @file_const_call

;; open("path") — Kernel#open on a local path (Python excludes an http URL / a ``|`` pipe argument).
(call
  method: (identifier) @file_open_m
  arguments: (argument_list)
  (#eq? @file_open_m "open")) @file_open_call
