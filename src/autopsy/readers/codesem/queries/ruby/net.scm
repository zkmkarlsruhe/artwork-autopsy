;; Ruby network-reach sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED (grep-guarded). Python reads the mechanism off the captures + resolves a
;; URL-literal argument to its host via urllib.parse (dataflow the query cannot do).
;;
;; DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the network ENDPOINT — a hosted
;; URL-literal seam becomes a fetch-mechanism host node. This analyzer owns the network-call BEHAVIOUR
;; — the primitive that reaches the net, for EVERY call (hosted or not). The two produce DIFFERENT
;; node kinds (endpoint vs behaviour); a hosted call is NOT a duplicate. It does NOT emit
;; fetch-mechanism (causal owns the endpoint). The only de-dup is EXACT identity WITHIN this analyzer.

;; require "net/http" / require "open-uri" / require "socket" — a net-lib dependency (Python checks the
;; lib string against the net-lib set; the presence of the client library IS a reach signal). Only
;; ``require`` (a gem/stdlib load) — ``require_relative`` is by definition a LOCAL relative file load.
(call
  method: (identifier) @req_m
  arguments: (argument_list (string (string_content) @req_lib))
  (#eq? @req_m "require")) @req_call

;; A constant / namespaced-constant receiver call: ``Net::HTTP.get`` / ``URI.open`` / ``TCPSocket.new``
;; / ``::URI.open`` / ``A::B::TCPSocket.new``. Python resolves the receiver's LEAF constant and routes
;; it (Net:: namespace, socket classes, open-uri); a non-net receiver is ignored.
(call
  receiver: [(constant) (scope_resolution)] @net_recv
  method: (identifier) @net_recv_m) @net_recv_call

;; open("http://…") — Kernel#open reaching a URL (open-uri). Python confirms the receiver-less shape +
;; that the first arg is an http URL (a bare ``open`` on a local path is file-io, owned by file.scm).
(call
  method: (identifier) @net_open_m
  arguments: (argument_list)
  (#eq? @net_open_m "open")) @net_open_call
