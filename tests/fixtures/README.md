Test-only key material

These PEM files are throwaway signing keys generated for the test suite
(`tests/v2.rs`). They are not production secrets and are not used by the
server at runtime: `jwks.json` only ever contains the matching public keys.
