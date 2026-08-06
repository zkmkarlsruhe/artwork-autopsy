; Network client CALL SITES — LOCATION only; the Python layer resolves mechanism + host.
;
;  * the LWP::Simple functional interface (`getstore`/`getprint`/`mirror`) — distinctive net funcs,
;    fixed set via a STRUCTURAL `#any-of?` (no regex);
;  * every method call `Invocant->method(...)` — captured broadly (invocant + method), because the
;    net decision needs a membership test on the invocant class (`LWP::UserAgent`, `Net::FTP`, …) or a
;    URL-gated method name (`$ua->get("http://…")`), which is resolution, not a structural predicate.
;
; The causal pass owns the URL ENDPOINT; this locates the network-call BEHAVIOUR. regex match-predicates are banned.
(function_call_expression
  function: (function) @net_fn
  (#any-of? @net_fn "getstore" "getprint" "mirror" "get" "head")) @net_call

; the bare no-paren form `getstore "http://…", $f` parses as `ambiguous_function_call_expression`.
(ambiguous_function_call_expression
  function: (function) @net_fn
  (#any-of? @net_fn "getstore" "getprint" "mirror" "get" "head")) @net_call

(method_call_expression
  invocant: (_) @net_inv
  method: (method) @net_meth) @net_mcall
