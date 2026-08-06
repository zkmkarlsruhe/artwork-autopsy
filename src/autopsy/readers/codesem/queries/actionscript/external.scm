;; ActionScript external reach-out (out of the player to the host / JS / OS) — LOCATION only.
;; Structural predicates only (#eq?/#any-of?); the regex match-predicate is BANNED. Python reads the fscommand
;; command literal off the located call.

;; fscommand("fullscreen", "true") — drives the standalone player / host
(call_expression
  function: (identifier) @fs_verb
  (#eq? @fs_verb "fscommand")) @fs_call

;; ExternalInterface.call(…) / ExternalInterface.addCallback(…) — into the host page JS
(call_expression
  function: (member_expression
    object: (identifier) @ei_obj
    property: (identifier) @ei_prop)
  (#eq? @ei_obj "ExternalInterface")
  (#any-of? @ei_prop "call" "addCallback")) @ei_call

;; System.exec(…) / System.setClipboard(…) — reach the OS / clipboard
(call_expression
  function: (member_expression
    object: (identifier) @sys_obj
    property: (identifier) @sys_prop)
  (#eq? @sys_obj "System")
  (#any-of? @sys_prop "exec" "setClipboard")) @sys_call

;; flash.system.System.* / flash.system.fscommand — the qualified AS3 reach-out
(member_expression
  object: (member_expression
    object: (identifier) @fsys_a
    property: (identifier) @fsys_b)
  property: (identifier) @fsys_c
  (#eq? @fsys_a "flash")
  (#eq? @fsys_b "system")
  (#any-of? @fsys_c "fscommand" "System")) @fsys_ref
