# Pattern adoption

Declared per the pattern canon adoption format; every claim is verified against code in this repo.

| Pattern | Status | Evidence |
|---|---|---|
| T1 | adopted | src/lib.rs:95 (PHC params parsed and bounds-checked before any Argon2 work) |
| P115 | adopted | src/pepper.rs:337 (previous pepper accepted, enabling rehash-on-login rotation) |
| P4 | partial | src/pepper.rs:132 (secret zeroized on drop) + src/pepper.rs:234 (Debug output redacted) |
