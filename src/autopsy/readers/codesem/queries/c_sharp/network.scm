;; C# network-call sites — LOCATION only. Structural predicates only (#eq?/#any-of?); the regex
;; match-predicate is BANNED. Each pattern captures the whole call plus a discriminator so Python can
;; read off the mechanism + resolve the URL argument (dataflow the query cannot do).
;;
;; The generic causal pass already lifts a URL-LITERAL seam (a string that is a hosted URL) as a
;; reach/endpoint; this query is the complement — it names the .NET network PRIMITIVE + call
;; behaviour for EVERY relevant call (hosted, relative or computed), which causal cannot characterise.

;; new WebClient() / new Socket() / new TcpClient() / new HttpClient() / new ClientWebSocket() ...
(object_creation_expression
  type: (identifier) @net_ctor
  (#any-of? @net_ctor
    "WebClient" "HttpClient" "HttpWebRequest" "WebRequest" "Socket"
    "TcpClient" "UdpClient" "TcpListener" "WebSocket" "ClientWebSocket")) @net_new

;; wc.DownloadString(...) / .DownloadData(...) / .OpenRead(...) / .GetResponse() ...
(invocation_expression
  function: (member_access_expression
    name: (identifier) @net_meth)
  (#any-of? @net_meth
    "DownloadString" "DownloadData" "DownloadFile" "OpenRead"
    "GetResponse" "GetResponseAsync" "GetStreamAsync" "GetAsync" "PostAsync")) @net_call

;; Dns.* / WebRequest.Create(...) / HttpWebRequest.Create(...)  — static entry points
(invocation_expression
  function: (member_access_expression
    expression: (identifier) @net_obj
    name: (identifier) @net_objmeth)
  (#any-of? @net_obj "Dns" "WebRequest" "HttpWebRequest")) @net_objcall
