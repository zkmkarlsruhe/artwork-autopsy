;; Java applet/render lifecycle methods — LOCATION only. Structural predicates only (#eq?/#any-of?);
;; the regex match-predicate is BANNED. The overridden lifecycle hooks: init/start/stop/destroy are the APPLET lifecycle
;; (interaction with the container); paint/update/run are the render/animation loop. Python splits the
;; two behaviour kinds by the method name.
(method_declaration
  name: (identifier) @lc_method
  (#any-of? @lc_method
    "init" "start" "stop" "destroy" "paint" "update" "run")) @lc_decl
