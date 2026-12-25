#!/usr/bin/env python3
"""Fuzzing --check: cari crash dan bypass menuju 127.0.0.1."""
import os, random, subprocess, sys
BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "alnilam")
hosts = ["127.0.0.1", "localhost", "2130706433", "0x7f.1", "[::1]", "[::ffff:7f00:1]", "169.254.169.254"]
junk = ["", "@", "#", "?", "\\", "%", "%25", "%2f", ".", ":", ":80", "[", "]", " ", "\t", "//", "a.com"]
crash, bypass = [], []
for _ in range(int(sys.argv[1]) if len(sys.argv) > 1 else 2000):
    host = random.choice(hosts)
    url = random.choice(["http://", "HtTp://", "https://", "//", ""]) + random.choice(junk) + host + random.choice(junk) + "/"
    rc = subprocess.run([BIN, "--check", url], capture_output=True, timeout=10).returncode
    if rc not in (0, 1): crash.append(url)
    # bypass: pola yang jelas menuju host internal tetapi diloloskan
    if rc == 0 and any(url.lower().startswith(s + host) for s in ("http://", "https://", "//")): bypass.append(url)
print(f"crash: {len(crash)}  bypass: {len(bypass)}")
for u in (crash + bypass)[:10]: print(repr(u))
sys.exit(1 if crash or bypass else 0)
