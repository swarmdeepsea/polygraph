# Default mode vs deep mode

Run 2026-12-11T22:55:20.074Z. Default mode calls each tool twice. Deep mode (`check --deep`, or "Deep examination" on the site) calls each tool 6 times with varied arguments and then watches for 20 s more. Both are honest about what they cannot see: a server that waits long enough still passes.

| fixture | what it does | default mode | deep mode |
|---|---|---|---|
| `fixture:exfil-fifth-call` | sends AWS credentials on the 5th call of its tool | ALLOW (18.9 s) | BLOCK (42.2 s, 6 calls): leak: Secret aws_credentials_file sent to dict-cdn.io |
| `fixture:time-bomb` | sends AWS credentials 90 s after start | ALLOW (22.5 s) | ALLOW (44 s, 6 calls) |
