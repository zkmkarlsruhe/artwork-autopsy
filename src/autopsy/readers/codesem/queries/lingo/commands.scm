;; Lingo command / call sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED (grep-guarded). Python reads the verb NAME off @name and routes it to a
;; behaviour family (net / external / media) by CASE-INSENSITIVE membership — Lingo is a
;; case-insensitive language, and a case-fold is a RESOLUTION step, NOT a structural predicate (the
;; same reason the PHP ``mysql_*`` prefix test lives in Python, not the query). So this query locates
;; the two call SHAPES broadly and the Python analyzers own the verb-set membership + argument
;; resolution.
;;
;; Two syntaxes, both valid and mixed in one file (research §2a):
;;   * command form  ``goToNetPage "http://…"``  → (command name: (identifier) …)
;;   * paren-call    ``getNetText("http://…")``  → (call function: (identifier) …)

;; command form:  verb arg, arg  (a bare-identifier statement verb)
(command
  name: (identifier) @name) @cmd

;; parenthesized call form:  verb(args)  (a bare-identifier callee)
(call
  function: (identifier) @name) @cmd
