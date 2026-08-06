;; Java reflection — loads classes / invokes methods by NAME at runtime. LOCATION only. Structural
;; predicates only (#eq?/#any-of?); the regex match-predicate is BANNED. A reflective indirection the analyst must judge
;; (the concrete target is computed, so the static call graph has a hole here).

;; Class.forName(…) / x.newInstance() / m.invoke(…) / c.getDeclaredMethod(…)  — the reflection API by
;; method name (the object is read in Python for the summary).
(method_invocation
  name: (identifier) @refl_method
  (#any-of? @refl_method "forName" "newInstance" "invoke" "getDeclaredMethod")) @refl_call
