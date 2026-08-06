;; BASH screen-scrape fetch mechanism — LOCATION only.
;; Match a (command) whose command_name is one of the fetch tools; capture the whole command so
;; Python can resolve variable expansions + extract the host (dataflow + URL parsing the query
;; cannot do). Structural #any-of? membership only — NO regex match-predicate (banned).
(command
  name: (command_name (word) @tool)
  (#any-of? @tool
    "lynx" "wget" "curl" "w3m" "links" "GET" "snarf" "fetch")) @cmd
