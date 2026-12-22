# Audit trail

- The frozen plan, generator, score, settings and evaluator were committed before trial generation in 6de20dd9c33df1351b3ed8246eab48744ecff541. All five digests remain unchanged. The protocol is a repository record, without external preregistration.
- The validation statistics use independently seeded, simulated integer sequences. The original authors' research workflow implemented both verifiers. No independent laboratory or reviewer is implied.
- The first C++ checker read a decimal score into an extended precision variable. This incorrectly treated a tied plain score for 1,000 grid points as exceeding its binary64 threshold. The checker now reads the serialized binary64 score as a double before comparison. The raw reference is rounded to binary64 at the decision boundary. The CAS formula, cutoffs, generated inputs, Python evaluator and outcomes were unchanged.
- The stored digest for sequences.tsv.gz covers decompressed bytes, allowing differences in gzip implementation. The other three output hashes cover exact file bytes.
