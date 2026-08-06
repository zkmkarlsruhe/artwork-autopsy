;; Lingo sprite cast-member swap — LOCATION only. ``sprite(N).member = member "X"`` is an assignment
;; whose left side is a property access ending in a ``member`` property. Python confirms the property
;; name (case-insensitively) and that the object is a ``sprite(…)`` call — a media-control behaviour
;; (the script re-points a sprite at a different cast member at runtime).

(assignment
  left: (property_access
    property: (identifier) @prop)) @assign
