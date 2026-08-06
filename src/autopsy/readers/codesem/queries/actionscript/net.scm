;; ActionScript network-navigation verbs — LOCATION only. Structural predicates only
;; (#eq?/#any-of?); the regex match-predicate is BANNED. Python reads the first argument off the
;; located call and decides whether it is a relative backend ref (the Flash->script seam). The
;; generic causal pass owns a URL-LITERAL endpoint; this query owns the call BEHAVIOUR (the verb +
;; whether the target is computed at runtime), for every net call hosted or relative.

;; bare-identifier form: getURL("…") / navigateToURL(…) / loadVariables("…", 0) / sendAndLoad(…)
(call_expression
  function: (identifier) @net_verb
  (#any-of? @net_verb
    "getURL" "navigateToURL" "loadVariablesNum" "loadVariables"
    "loadVars" "sendAndLoad" "loadPolicyFile")) @net_call

;; method form: this.loadVariables("data.php") / conn.sendAndLoad(…) / lv.loadPolicyFile(…)
(call_expression
  function: (member_expression property: (identifier) @net_verb)
  (#any-of? @net_verb
    "loadVariablesNum" "loadVariables" "loadVars" "sendAndLoad" "loadPolicyFile")) @net_call

;; XML.load("data.xml") — the classic AS2 XML fetch (object XML, property load)
(call_expression
  function: (member_expression
    object: (identifier) @net_obj
    property: (identifier) @net_verb)
  (#eq? @net_obj "XML")
  (#eq? @net_verb "load")) @net_call

;; constructor mechanisms: new URLLoader() / new URLRequest("…") / new XMLSocket() / new LoadVars()
(call_expression
  function: (new_expression (identifier) @net_verb)
  (#any-of? @net_verb
    "URLLoader" "URLRequest" "URLStream" "XMLSocket" "Socket" "LoadVars")) @net_call
