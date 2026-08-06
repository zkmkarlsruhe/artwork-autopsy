; PowerShell .NET method invocations `$obj.Method(args)` — LOCATION only; the Python layer keeps the
; network methods (`DownloadString` / `DownloadFile` / `OpenRead` / `UploadString` / …) by a
; membership test on the resolved method name. Structural predicates only; regex banned.
(invokation_expression
  (member_name (simple_name) @method)) @call
