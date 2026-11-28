- A confidential client whose tokens are sender-constrained, by a DPoP proof
  or by its certificate, keeps its refresh token: a refresh starts its idle
  time again and answers no new `refresh_token`, and the audit records
  `refresh-kept` (FAPI 2.0 Security Profile §5.3.2.1 and its Note 1). A
  public client, and a confidential client that binds nothing, still rotate,
  with the repeat window and reuse detection as before. The OpenID Foundation
  suite's FAPI refresh module now passes in both FAPI plans.
