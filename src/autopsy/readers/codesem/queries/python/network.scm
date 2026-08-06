;; Python network-call sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Each pattern captures the whole call so Python can resolve the dotted
;; callee (dataflow the query cannot do) + read a literal URL argument for its host.
;;
;; The generic causal pass already lifts a URL-LITERAL seam (a hosted http(s) string) as a reach /
;; ENDPOINT; this query is the complement — it names the network client PRIMITIVE + call BEHAVIOUR for
;; EVERY relevant call (hosted, bare-host, or computed), which causal cannot characterise.

;; obj.method(...) where obj is a known net module → Python confirms the verb (get/post/socket/…)
(call
  function: (attribute
    object: (identifier) @net_obj
    attribute: (identifier) @net_meth)
  (#any-of? @net_obj "requests" "httpx" "socket")) @net_call

;; <anything>.<specific-net-method>(...) — urllib urlopen / http.client HTTP(S)Connection / socket
(call
  function: (attribute
    attribute: (identifier) @net_leaf)
  (#any-of? @net_leaf
    "urlopen" "urlretrieve" "HTTPConnection" "HTTPSConnection" "create_connection")) @net_call

;; bare urlopen(...) / urlretrieve(...) — from `from urllib.request import urlopen`
(call
  function: (identifier) @net_id
  (#any-of? @net_id "urlopen" "urlretrieve")) @net_call
