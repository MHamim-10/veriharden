# veriharden-scanner

The assessment engine behind VeriHarden. It is a plain Python package with no
web-framework imports, so it can be tested on its own.

## Rules this package enforces

- Only `net/` opens sockets. Check modules receive data, never connections.
- Every target address is resolved once per scan, validated against the
  address policy, and then pinned: all connections go to those IPs, with the
  original hostname used for TLS SNI and certificate verification.
- Only ports 80 and 443 in production; redirects are followed on the same host
  only; response headers are capped at 64 KB; bodies are never read.

## Run the tests

```bash
pip install -e ".[dev]"
pytest
```

Tests use local HTTP/TLS servers on 127.0.0.1 with a test-only address policy
and a throwaway certificate authority. They never contact real websites.
