# Validation evidence

The repository includes the archived score data for Studies A–C and a deterministic recipe for regenerating Study D. The downloadable release also provides the full Study D sequences.

## Studies A–C

From the repository root, verify and extract the historical analysis in an empty working directory. With Python 3.12 and the listed dependencies installed, run the following commands.

```bash
(cd evidence && sha256sum -c SHA256SUMS)
unzip -q evidence/SwarmReconGuard_A-C.zip -d historical
cd historical
sha256sum -c SHA256SUMS
python crosscheck.py
python spacing/test_spacing.py
```

See the extracted README.md and spacing/README.md for dependencies, reconstruction and analysis commands. Keep the 2,760 original service trials separate from the exploratory rescoring. The full historical event archive is external. Its digest and the original source revision are documented in the extracted README.

## Study D

Run `bash validation/cas/reproduce.sh` from the repository root. Compare the output with study-d-cells.csv and study-d-summary.md in this directory. The [validation guide](../validation/cas/README.md) explains the frozen decision rule, the eight simulated indexing policies, three controls and limits of the results. The full Study D release ZIP includes a copy of the scripts. After extraction, run `bash reproduce.sh` in that directory.

The repository software uses the Apache-2.0 licence. See the [software citation](../CITATION.cff) for attribution.
