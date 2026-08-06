;; JavaScript network-call sites — LOCATION only. Each pattern captures the whole call plus a
;; discriminator so Python can read off the mechanism + resolve the method / URL argument (dataflow
;; the query cannot do). Structural predicates only (#eq?/#any-of?) — NO regex match-predicate (banned).
;;
;; The generic causal pass already lifts a URL-LITERAL seam (fetch/XHR/img.src with a literal URL) as
;; a reach; this query is the NON-URL-literal complement — it names the mechanism + HTTP method + the
;; response handling that causal cannot characterise, and covers relative/computed targets too.

;; fetch(<url>, …)
(call_expression
  function: (identifier) @fetch_fn
  (#eq? @fetch_fn "fetch")) @fetch_call

;; xhr.open("POST", <url>)  — the first arg being an HTTP verb is checked in Python (not window.open)
(call_expression
  function: (member_expression
    property: (property_identifier) @open_prop)
  (#eq? @open_prop "open")) @open_call

;; navigator.sendBeacon(<url>, …)
(call_expression
  function: (member_expression
    object: (identifier) @beacon_obj
    property: (property_identifier) @beacon_prop)
  (#eq? @beacon_obj "navigator")
  (#eq? @beacon_prop "sendBeacon")) @beacon_call

;; $.get / $.post / $.ajax(<url>, …)  — jQuery ajax family
(call_expression
  function: (member_expression
    object: (identifier) @jq_obj
    property: (property_identifier) @jq_prop)
  (#any-of? @jq_obj "$" "jQuery")
  (#any-of? @jq_prop "get" "post" "ajax")) @jq_call

;; new WebSocket(<url>)
(new_expression
  constructor: (identifier) @ws_ctor
  (#eq? @ws_ctor "WebSocket")) @ws_call

;; <expr>.src = "<url>"  — image / pixel beacon (Python requires an http(s) literal RHS)
(assignment_expression
  left: (member_expression
    property: (property_identifier) @src_prop)
  right: (string) @src_str
  (#eq? @src_prop "src")) @src_call
