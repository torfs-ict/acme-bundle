# Integration tests

These tests run against [Pebble](https://github.com/letsencrypt/pebble), Let's Encrypt's test CA. Pebble is set up to require External Account Binding (EAB) and to reuse valid authorizations, so a second order for the same names comes back already authorized.

- `PebbleTest` runs the ACME client on its own: EAB, dns-01 through challtestsrv, authorization reuse, ARI and profiles.
- `RenewalAgainstPebbleTest` runs one whole `Renewer::run()` on the in-memory stores: dns-01 through a challenge provider, then an install on the fake Forge.

```sh
docker compose -f tests/Integration/pebble/compose.yaml up -d
composer test-integration          # on the host, where Pebble listens on localhost
docker compose -f tests/Integration/pebble/compose.yaml down
```

When Pebble isn't running, the tests skip themselves. CI runs them with `--fail-on-skipped`.
