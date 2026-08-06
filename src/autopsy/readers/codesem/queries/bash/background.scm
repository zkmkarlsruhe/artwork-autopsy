;; BASH background operator — LOCATION only. A trailing `&` backgrounds a job (process-control). The
;; anonymous `&` token is distinct from `&&` (logical-and) and `>&` (fd redirect), so matching the bare
;; token is precise. Python filters out any `&` that sits inside a fork-bomb function (counted there).
"&" @bg
