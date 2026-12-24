- Connected apps shows everything an app may do (#1458): for each resource
  server the scopes of every live grant and every remembered consent, each with
  whether the app may read, change or delete. It showed one of them, without
  what the app may do with it. The `manage` document of the interaction API
  carries `servers` in place of an app's `scopes`; a UI of your own reads the
  new member.
