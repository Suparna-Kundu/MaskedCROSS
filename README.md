# MaskedCROSS

Status: **Implementation complete; public release pending**

This repository will host the reference implementation accompanying:
[Masked CROSS: Masking CROSS Digital Signature Scheme at Arbitrary Order].

The masked CROSS signer (gadgets GO --G8, described in the paper) has been implemented and benchmarked; the results reported in the paper reflect this implementation. The source code will be published here following the review process.

## What will be included
- Masked signing implementation for RSDP(G) variant, generic in the number of shares d.
- Benchmark harness used to produce the cycle-count figures in Section 6.
- Test vectors and KAT files
