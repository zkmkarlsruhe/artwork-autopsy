;; HTML inline event handlers — an on<event>="…" attribute wires an interaction. LOCATION only,
;; restricted to the known DOM events via an exact #any-of? set (a structural predicate, NOT a regex
;; prefix test — no regex match-predicate). Python strips the leading "on" to the event name. The handler
;; BODY (its JS) is re-parsed as an injection by the causal pass; this query only names the event.
(attribute
  (attribute_name) @attr
  (#any-of? @attr
    "onclick" "onload" "onkeydown" "onkeyup" "onmousemove"
    "onmousedown" "onsubmit" "onmessage" "ontouchstart")) @attribute
