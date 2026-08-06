;; Java network primitives — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED (grep-guarded). Python reads off the mechanism + resolves a URL-literal
;; argument to its host via urllib.parse (dataflow the query cannot do).
;;
;; DIVISION OF LABOUR WITH ``causal``: the generic causal pass owns the network ENDPOINT — a hosted
;; ``new URL("http://…")`` seam becomes a fetch-mechanism host node. This analyzer owns the network
;; call BEHAVIOUR — the primitive that reaches the net, for EVERY call (hosted or not), which causal
;; cannot characterise. The two produce DIFFERENT node kinds (endpoint vs behaviour); a hosted call is
;; NOT a duplicate. The only de-dup is EXACT identity WITHIN this analyzer.

;; new URL(…) / new Socket(…) / new ServerSocket(…) / new DatagramSocket(…) / new MulticastSocket(…) /
;; new HttpClient(…)  — a net-primitive constructor named by a simple identifier.
(object_creation_expression
  type: (type_identifier) @net_ctor
  (#any-of? @net_ctor
    "URL" "Socket" "ServerSocket" "DatagramSocket" "MulticastSocket" "HttpClient")) @net_new

;; new java.net.Socket(…)  — the same, fully-qualified: match the FINAL type segment.
(object_creation_expression
  type: (scoped_type_identifier
    (type_identifier) @net_ctor
    (#any-of? @net_ctor
      "URL" "Socket" "ServerSocket" "DatagramSocket" "MulticastSocket" "HttpClient"))) @net_new

;; url.openConnection() / url.openStream()  — the connect primitive on a URL.
(method_invocation
  name: (identifier) @net_method
  (#any-of? @net_method "openConnection" "openStream")) @net_call

;; InetAddress.getByName(…) / HttpClient.newHttpClient() / HttpClient.newBuilder()  — a net factory
;; on a net class (the class is the object identifier).
(method_invocation
  object: (identifier) @net_obj
  (#any-of? @net_obj "InetAddress" "HttpClient")) @net_factory

;; HttpURLConnection / URLConnection referenced as a type (a cast / field / local decl) — a net
;; primitive even where the connect call is elsewhere.
((type_identifier) @net_type
  (#any-of? @net_type "HttpURLConnection" "URLConnection"))
