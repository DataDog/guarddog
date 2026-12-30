# GuardDog Evaluation Suite

Measures detection quality: recall on known-malicious packages and false positive rate on legitimate packages.

> **Safety:** Malicious packages are extracted and scanned inside a [Nono](https://nono.sh) kernel-level sandbox with no network access and restricted filesystem. `nono-py` is installed automatically by `uv`. Pass `--no-sandbox` to skip (not recommended).

## How it works

```
                             malicious-software-packages-dataset (GitHub)
                                              |
                                              v
                    +-------------------------------------------------+
                    |  1. CLUSTER  (cluster.py)                       |
                    |     Download ZIPs, fingerprint code in sandbox,  |
                    |     group duplicates by similarity               |
                    |                                                 |
                    |     Output: cluster_index.json                  |
                    +-------------------------------------------------+
                                              |
                                              v
                    +-------------------------------------------------+
                    |  2. SAMPLE  (recall.py --regenerate-samples)     |
                    |     Pick diverse packages (1-per-cluster),       |
                    |     prioritize compromised_lib, exclude empties  |
                    |                                                 |
                    |     Output: recall_samples.json                 |
                    +-------------------------------------------------+
                                              |
                         +--------------------+--------------------+
                         |                                         |
                         v                                         v
          +-----------------------------+           +-----------------------------+
          |  3a. SCAN MALICIOUS         |           |  3b. SCAN BENIGN            |
          |      (recall.py)            |           |      (benchmark.py)         |
          |                             |           |                             |
          |  Download ZIPs from GitHub, |           |  Fetch top-1000 packages    |
          |  extract in sandbox,        |           |  from PyPI/npm, scan with   |
          |  scan with guarddog         |           |  guarddog                   |
          |                             |           |                             |
          |  Output: recall_results/    |           |  Output: results/           |
          +-----------------------------+           +-----------------------------+
                         |                                         |
                         +--------------------+--------------------+
                                              |
                                              v
                    +-------------------------------------------------+
                    |  4. REPORT  (run.py --phase report)              |
                    |     Compute TP/FP/FN/TN at threshold,           |
                    |     precision, recall, F1, MCC                  |
                    |                                                 |
                    |     Output: combined_report.html                |
                    +-------------------------------------------------+
```

**Key files:**
- `cluster_index.json` -- checked in, maps packages to duplicate clusters
- `recall_samples.json` -- checked in, the curated sample of malicious packages
- `evals/workdir/` -- gitignored, all scan results and cached downloads

## Quick start

```bash
# Run the full combined evaluation (FP + recall + metrics)
uv run evals/run.py

# Customize
uv run evals/run.py --benign-packages 500 --workers 10 --threshold 5.0

# Change detection threshold and regenerate report (no re-scanning)
uv run evals/run.py --phase report --threshold 3.0

# Resample malicious packages from the dataset
uv run evals/run.py --regenerate-samples --samples-per-ecosystem 500
```

## What it does

### False positive measurement (benchmark.py)
1. **Fetches** the top N most-popular packages from PyPI and NPM
2. **Scans** each package with the locally-installed `guarddog`
3. **Generates** a report with score distributions, rule trigger rates, and per-package details

Since these are well-known legitimate packages, any findings are noise.

### Recall measurement (recall.py)
1. **Downloads** known-malicious package ZIPs from [DataDog/malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset/)
2. **Extracts and scans** each package inside a [Nono](https://nono.sh) sandbox (no network, restricted filesystem)
3. **Generates** a report with recall rates, score distributions, false negatives, and per-package details

Prioritizes compromised_lib packages (supply chain attacks) which are rare and high-value.

### Combined evaluation (run.py)
1. **Runs both** benchmarks above
2. **Computes** precision, recall, and F1 score at a configurable detection threshold
3. **Generates** a combined report with confusion matrix, overlaid score histograms, score statistics, and a threshold sweep table

## run.py CLI options

| Flag | Default | Description |
|------|---------|-------------|
| `--work-dir` | `evals/workdir` | Working directory for all data/results/reports |
| `--phase` | `all` | `all` runs both benchmarks + report; `report` regenerates from cached results |
| `--ecosystems` | `pypi npm` | Ecosystems to evaluate (`pypi`, `npm`) |
| `--benign-packages` | `1000` | Top N legitimate packages per ecosystem |
| `--workers` | `10` | Parallel scan threads |
| `--threshold` | `5.0` | Risk score threshold for "detected" classification |
| `--timeout` | `300` | Per-package scan timeout in seconds |
| `--no-sandbox` | off | Skip Nono sandbox for recall (DANGEROUS) |
| `--regenerate-samples` | off | Resample malicious packages from the dataset |
| `--samples-per-ecosystem` | `250` | Total malicious samples per ecosystem (compromised_lib first, then malicious_intent) |
| `--seed` | random | Hex seed for sampling reproducibility (printed on generation) |
| `--max-per-cluster` | `3` | Max packages per duplicate cluster (0=no dedup, requires `cluster_index.json`) |

## Output

Results are saved to `evals/workdir/` (gitignored):
- `data/` -- cached package lists
- `results/` -- individual FP scan results (resumable)
- `recall_results/` -- individual recall scan results (resumable)
- `malicious_zips/` -- cached malicious package downloads
- `report.html` -- FP benchmark report
- `recall_report.html` -- recall benchmark report
- `combined_report.html` -- combined precision/recall/F1 report

## Sample set

`recall_samples.json` contains a curated set of malicious packages pinned to a dataset commit SHA. When regenerating:

- **compromised_lib** packages (supply chain attacks) are always prioritized, filling up to half the per-ecosystem budget
- **malicious_intent** packages fill the rest, randomly sampled
- A cryptographic seed is generated and stored for reproducibility
- Pass `--seed <hex>` to reproduce a specific sample

```bash
# Resample with 500 packages per ecosystem
uv run evals/run.py --regenerate-samples --samples-per-ecosystem 500

# Reproduce a previous sample
uv run evals/run.py --regenerate-samples --seed a1b2c3d4e5f6a7b8
```

## Deduplication via clustering

The malicious-software-packages dataset contains many near-identical packages (same malware template with different package names). Without deduplication, the eval over-weights a few malware families.

`cluster.py` processes the full dataset, fingerprints each package, and groups duplicates into clusters. The resulting `cluster_index.json` is used during sampling to cap how many packages are drawn from each cluster.

### How it works

- **malicious_intent**: hashes the full normalized source code (package name and version replaced with placeholders)
- **compromised_lib**: runs guarddog to identify the malicious code, then hashes the threat code snippets

All fingerprinting runs inside a Nono sandbox (no network, restricted filesystem).

### Building the cluster index

```bash
# Downloads all package ZIPs from GitHub (skip > 100 MB)
uv run evals/cluster.py --ecosystems pypi npm

# Or from a local clone of the dataset (faster, avoids many API calls)
uv run evals/cluster.py --dataset-path /path/to/malicious-software-packages-dataset

# Customize
uv run evals/cluster.py --ecosystems pypi --workers 10 --max-zip-size 100
```

The cluster index is checked into the repo so it only needs to be rebuilt when the dataset changes.

### Sampling with deduplication

```bash
# Resample with at most 3 packages per cluster
uv run evals/recall.py --regenerate-samples --samples-per-ecosystem 500 --max-per-cluster 3

# Disable deduplication
uv run evals/recall.py --regenerate-samples --samples-per-ecosystem 500 --max-per-cluster 0
```

The report includes a **cluster-level recall** metric: how many distinct malware families are detected (at least one package in the cluster detected).

---

## Running individual benchmarks

### benchmark.py -- FP benchmark

```bash
uv run evals/benchmark.py
uv run evals/benchmark.py --max-packages 50 --ecosystems pypi
uv run evals/benchmark.py --phase report
```

| Flag | Default | Description |
|------|---------|-------------|
| `--max-packages` | `1000` | Top N packages per ecosystem |
| `--workers` | `20` | Parallel scan threads |
| `--guarddog-bin` | auto-detected | Path to guarddog binary |
| `--force-fetch` | off | Re-fetch package lists even if cached |

### recall.py -- Recall benchmark

```bash
# Requires nono-py: pip install nono-py
uv run evals/recall.py
uv run evals/recall.py --ecosystems pypi --workers 3
uv run evals/recall.py --dataset-path /path/to/local/clone
uv run evals/recall.py --regenerate-samples --samples-per-ecosystem 100
```

| Flag | Default | Description |
|------|---------|-------------|
| `--workers` | `5` | Parallel worker subprocesses |
| `--timeout` | `120` | Per-package timeout in seconds |
| `--dataset-path` | none | Local clone of the malicious dataset (skip downloads) |
| `--no-sandbox` | off | Skip Nono sandbox (DANGEROUS) |
| `--ecosystems` | `pypi npm` | Ecosystems to scan/regenerate (`pypi`, `npm`, `go`) |
| `--samples-file` | none | Local sample inventory (JSON) to scan instead of `recall_samples.json`; skips the fetch phase, so the zips must already be staged in `<work-dir>/malicious_zips/<ecosystem>/` |
| `--samples-per-ecosystem` | `250` | Total samples per ecosystem when regenerating |

## Interpreting results

- **Score distribution (FP)**: on legitimate packages, most should score 0-3. Rules firing on >10% of packages are too noisy.
- **Score distribution (recall)**: on malicious packages, scores should skew high. Low-scoring malicious packages are false negatives.
- **Threshold sweep**: the combined report shows precision/recall/F1 at every integer threshold, helping pick the right operating point.
- **By category**: compromised_lib (backdoored real packages) are harder to detect than malicious_intent (purpose-built malware). Track both separately.

## Scanning a local sample inventory

`--samples-file` lets the recall pipeline run against a locally staged,
version-pinned corpus instead of downloading from the dataset. The inventory
is a JSON object with a `samples` array; each entry carries the same fields as
`recall_samples.json` (`package`, `ecosystem`, `category`, `zip_path`) plus any
provenance fields you want to keep alongside the result.

```bash
# Use paths for your own local inventory and staged ZIP workspace.
SAMPLES_FILE=/path/to/local-samples.json
WORK_DIR=/path/to/staged-evaluation

# ZIPs must already exist under "$WORK_DIR/malicious_zips/<ecosystem>/".
uv run evals/recall.py --phase scan --ecosystems pypi npm \
    --samples-file "$SAMPLES_FILE" --work-dir "$WORK_DIR"
uv run evals/recall.py --phase report --ecosystems pypi npm \
    --samples-file "$SAMPLES_FILE" --work-dir "$WORK_DIR"
```

The fetch phase is skipped when `--samples-file` is given. Both the scan and
report phases use the same selection: an empty selection fails loudly instead
of producing a zero-sample report, and the report counts only cached results
for samples in the selected inventory (selected samples with no result yet
are listed as a warning). Per-sample metadata sidecars
(`<work-dir>/metadata/<ecosystem>/<case>.json`, containing `name` and
`version`) are picked up automatically when present, which lets metadata
detectors run for local directories; the sandboxed worker is granted read
access to the sidecar wherever it lives.

Treat a locally assembled corpus as a development/regression set, not an
unbiased holdout: report its size and composition alongside any recall figure.
