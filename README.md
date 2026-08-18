# Masked CROSS Sign

C11 implementation. Needs `gcc` (or clang). OpenSSL is optional and only used by the KAT checksum step.

```bash
make test      # build then run correctness tests
make bench     # Sign overhead ρ (RSDPG-fast, unmasked vs d = 2,3)
make profile   # Sign phase breakdown (RSDPG-fast, d = 2,3)
```

`make test` compiles each target, then runs it. It covers the unmasked baseline, gadgets, and end-to-end masked Sign at `d ∈ {1,2,3}` for both parameter sets.

`make bench` and `make profile` report **RSDPG-fast** only (the parameter set used in the paper).
