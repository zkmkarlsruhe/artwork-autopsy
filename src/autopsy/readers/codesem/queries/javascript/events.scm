;; JavaScript interaction wiring — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is banned. Python collects the event names + de-dups them in source order.

;; el.addEventListener("<event>", handler)  — the event string is any literal (unrestricted)
(call_expression
  function: (member_expression
    property: (property_identifier) @ael_prop)
  arguments: (arguments (string) @ael_ev)
  (#eq? @ael_prop "addEventListener")) @ael_call

;; el.on<event> = handler  — the on-handler assignment form, restricted to the known DOM events
;; (mirrors the scanner it replaces). The "on" prefix is expressed as an exact #any-of? set, not a
;; regex prefix test, so it stays a structural predicate.
(assignment_expression
  left: (member_expression
    property: (property_identifier) @on_prop)
  (#any-of? @on_prop
    "onclick" "onload" "onkeydown" "onkeyup" "onmousemove"
    "onmousedown" "onsubmit" "onmessage" "ontouchstart")) @on_assign
