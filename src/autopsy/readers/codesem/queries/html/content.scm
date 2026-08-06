;; HTML rendered content — the human-visible words of the work: the <title> + the h1-h3 headings.
;; LOCATION only (#any-of? on the tag name; no regex match-predicate). Python lifts the inner text
;; (joining the descendant text nodes, dropping nested markup) and separates title from headings.
(element
  (start_tag (tag_name) @tag)
  (#any-of? @tag "title" "h1" "h2" "h3")) @el
