- The audit record of a call the console makes for a person can name the
  person's address, where it always named the console's (#1444). The console
  passes the address on in `X-Forwarded-For`. List the console in
  FerroSMART's `[server] trusted_proxies`, with
  `forwarded_header = "x-forwarded-for"`, for FerroSMART to believe it.
