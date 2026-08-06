;; ActionScript interaction wiring — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. Python reads the event name off the located call and keeps only the known
;; event vocabulary (mirrors the scanner it replaces), then emits ONE interaction fact.

;; on (release) { … } / on (press, dragOut) { … } — the FFDec AS1/AS2 button-handler wrapper.
;; FFDec output parses this as a call named "on" whose parameters are the event identifiers.
(call_expression
  function: (identifier) @on_verb
  (#eq? @on_verb "on")) @on_call

;; onClipEvent (load) { … } / onClipEvent (enterFrame) { … } — the movie-clip handler wrapper.
(call_expression
  function: (identifier) @clip_verb
  (#eq? @clip_verb "onClipEvent")) @clip_call

;; obj.addEventListener(MouseEvent.CLICK, handler) — the AS3 listener form.
(call_expression
  function: (member_expression property: (identifier) @ael_verb)
  (#eq? @ael_verb "addEventListener")) @ael_call
