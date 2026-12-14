- The feature `test-support` is renamed `test-values`, since clippy's
  `redundant_feature_names` refuses the `-support` suffix. A product that
  enables it in its tests enables `test-values` instead.
