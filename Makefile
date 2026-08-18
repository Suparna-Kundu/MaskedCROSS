# Masked CROSS Sign v2.0 — self-contained. Requires only a C11 compiler.
# (OpenSSL optional, for the KAT-checksum step; auto-skipped if absent.)

.PHONY: test bench profile clean help
help:
	@echo "make test     - build then run the full correctness suite"
	@echo "make bench    - Sign overhead ρ for RSDPG-fast (unmasked, d=2,3)"
	@echo "make profile  - Sign phase breakdown for RSDPG-fast (d=2,3)"
	@echo "make clean    - remove build artifacts and fixtures"

test:
	@bash run_all_tests.sh

bench:
	@bash impl/bench/build_bench.sh

profile:
	@bash impl/bench/build_profile_table9.sh

clean:
	@rm -rf baseline/bin baseline/kat impl/bench/bin test_results.log
	@rm -rf /tmp/cross_profile /tmp/cross_profile_table9
	@find . -name '*.o' -delete 2>/dev/null || true
	@echo "cleaned."
