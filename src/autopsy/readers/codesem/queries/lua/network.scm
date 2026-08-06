;; Lua network primitives — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Python resolves the module string / URL host (dataflow the
;; query cannot do). The generic causal pass owns the URL-LITERAL ENDPOINT; this query is the
;; complement — it names the network BEHAVIOUR for EVERY relevant call (hosted, relative or computed).

;; require("socket") / require("socket.http") / require("http") — a network client library load.
;; Python reads the string argument and keeps only the network modules (socket* / http* / luasec …).
(function_call
  name: (identifier) @req_fn
  (#eq? @req_fn "require")) @req_call

;; socket.* — any luasocket primitive call (socket.connect / socket.tcp / socket.http.request …).
(function_call
  name: (dot_index_expression
          table: (identifier) @net_obj
          field: (identifier) @net_field)
  (#eq? @net_obj "socket")) @net_call

;; http.request / https.request / http.get / http.post — a luasocket/luahttp request primitive.
(function_call
  name: (dot_index_expression
          table: (identifier) @net_obj
          field: (identifier) @net_field)
  (#any-of? @net_obj "http" "https")
  (#any-of? @net_field "request" "get" "post")) @net_httpcall
