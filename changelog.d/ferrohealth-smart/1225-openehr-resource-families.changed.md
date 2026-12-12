- Breaking: `ResourceFamily` gains the `Extension` variant and
  `ResourceSelector` the `Extension` variant, so a product that matches
  either exhaustively adds an arm, and `SmartOptions` gains the
  `family_capabilities` field, which a struct literal without
  `..SmartOptions::default()` names.
