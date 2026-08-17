# MaskedCROSS

Status: **Implementation complete; public release pending**

This repository host the reference implementation accompanying:
[Masked CROSS: Masking CROSS Digital Signature Scheme at Arbitrary Order].

The masked CROSS signature algorithm (gadgets GO-- G8, as described in the paper) has been implemented and benchmarked. The results reported in the paper are reflected in this implementation. 

## Contents
- Masked signing implementation for RSDP(G) variant, generic in the number of shares d.
- Benchmark harness used to produce the cycle-count figures in Section 6.
- Test vectors and KAT files
