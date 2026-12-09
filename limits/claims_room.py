#!/usr/bin/env python3
"""How many bytes of claims JSON fit before a JWT hits a size limit. Reads the tokens written by measure."""
import sys
d = sys.argv[1]
print("Claims JSON bytes that fit before a limit is hit (cookie named 'session'; header 'Authorization: Bearer ')")
print(f"{'alg':10} {'header+sig':>10} {'test claims':>12} {'4096 cookie':>12} {'8192 header line':>17}")
for alg in ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
    h, c, s = open(f"{d}/{alg}.jwt").read().split(".")
    fixed = len(h) + len(s) + 2
    used = len(c) * 3 // 4
    room = lambda limit, over: max(0, (limit - over - fixed) // 4 * 3)
    print(f"{alg:10} {fixed:>10} {used:>12} {room(4096, len('session=')):>12} {room(8192, len('Authorization: Bearer ')):>17}")
