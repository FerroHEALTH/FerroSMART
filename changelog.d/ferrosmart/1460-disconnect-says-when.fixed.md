- Connected apps says when a disconnected app's access ends (#1460): it gets no
  new access from that moment, and an access token it already holds works at a
  resource server that validates tokens itself until it expires, within
  `access_token_lifetime`. The page said that the access ends at once. The
  `manage` document carries the time as `access_token_lifetime`.
