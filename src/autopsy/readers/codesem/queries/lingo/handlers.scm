;; Lingo handler definitions — LOCATION only. ``on <event> … end`` is a handler; the handler name IS
;; the trigger. Python splits the name (case-insensitively) into an interaction event (mouseUp/keyDown/
;; rollOver/…) vs a lifecycle event (startMovie/enterFrame/idle/…) — the interaction-vs-lifecycle set
;; membership is a RESOLUTION step, not a structural predicate.

(handler
  name: (identifier) @name) @handler
