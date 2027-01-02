- An authorization request is stored, a code is redeemed and a client's own token is recorded only while
  the client is enabled, and disabling the client ends all that was stored before it. Neither disabling a
  client nor clearing its first-party mark waits for a provider that is being asked about a refresh (#1574).
