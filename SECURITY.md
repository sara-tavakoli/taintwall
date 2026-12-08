# Security policy

taintwall is a defence-in-depth layer, not a guarantee. Read the limitations in the README before
relying on it.

If you find a bypass, for example an exfiltration transform or a poisoning technique that
taintwall should reasonably catch, please open a GitHub security advisory (Security → Report a
vulnerability) instead of a public issue. Include a minimal trace (the tool listings, results and
the call that got through), in the format used by `taintwall/bench/scenarios.py`. Confirmed
bypasses are added to the benchmark.
