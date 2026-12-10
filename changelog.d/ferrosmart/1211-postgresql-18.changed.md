- FerroSMART runs on PostgreSQL 18 as well as 19 and refuses a server older
  than 18 at start instead of older than 19. PostgreSQL 19 stays the default
  of the quickstart and the test suite; CI runs the store cases on both.
