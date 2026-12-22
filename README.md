# ViNE: Comparing Vector RAG, Text2Cypher and GraphRAG for Vulnerabilities in Nested Dependencies

Compares three ways of answering security questions about Python applications with an LLM:
**Vector RAG**, **Text2Cypher** and **Hybrid GraphRAG**.

The data is a knowledge graph of 20 real Python applications, their fully resolved dependencies
and the known vulnerabilities (advisories) affecting them, stored in Neo4j together with a text
corpus and embeddings for retrieval. Questions with known answers are generated from the graph,
each system answers them, and the answers are scored against the ground truth.

## Project layout

```
ViNE/
├── neo4j_db.py               # Neo4j connection shared by all code (reads .env)
├── docker-compose.yaml       # local Neo4j 5 with APOC
├── dataset/                  # part 1: building the dataset
│   ├── dataset.toml          # what the dataset contains: applications, freeze date, target Python/platform
│   ├── config.py             # all paths; loads dataset.toml and exposes its values
│   ├── collect/              # stage 1: locks, dependencies, vulnerabilities
│   ├── graph/                # stage 2: build graph.json and load it into Neo4j
│   ├── corpus/               # stage 3: text corpus, embeddings, vector and keyword indexes
│   ├── questions/            # ground truth and evaluation questions generated from the graph
│   ├── data_statistics.py    # dataset statistics and charts -> stats/
│   ├── stats/                # statistics.json, pairs_by_depth.svg, installation_sizes.svg
│   └── data/
│       ├── locks/            # <app>.txt, fully resolved dependency locks
│       ├── missing_requirements.txt   # package versions deps.dev has no requirement data for
│       ├── pip_reports/      # pip metadata for those packages (fallback source)
│       └── processed/        # graph.json, corpus.jsonl, embeddings_<model>.jsonl, neo4j_schema.txt,
│                             # ground_truth.jsonl, questions/
└── evaluation/               # part 2: comparing the systems
    ├── config.toml           # LLM, retrieval settings, question split, judge, prices
    ├── common.py             # shared prompt rules, RAGSystem base class, question loading
    ├── models.py             # structured answer schema (Answer, Upgrade)
    ├── vectorrag/            # Vector RAG: hybrid vector + keyword search over the corpus
    ├── text2cypher/          # Text2Cypher: LLM writes a read-only Cypher query
    ├── graphrag/             # Hybrid GraphRAG: Vector RAG search + graph traversal from the hits
    ├── generate_answers.py   # runs every system on every question -> results/<split>/<timestamp>/
    ├── evaluate.py           # scores the newest run -> evaluation.json
    ├── compare_fusion.py     # retrieval-only comparison of ways to fuse vector and keyword results
    └── results/              # committed runs on the test split
```

All generated data except the embeddings is committed, so the evaluation can be rerun
without rebuilding the dataset (see [Quick start](#quick-start)).

## Setup

Requires Python 3.13+, [uv](https://docs.astral.sh/uv/), Docker and an OpenAI API key.

1. Install dependencies:
   ```bash
   uv sync
   ```
2. Create `.env` from the template and set `NEO4J_PASSWORD` and `OPENAI_API_KEY`:
   ```bash
   cp .env.example .env
   ```
3. Start Neo4j (browser at http://localhost:7476, Bolt at `bolt://localhost:7689`):
   ```bash
   docker compose up -d
   ```

All commands below are run **from the project root**. Python code is run as modules
(`python -m ...`) so that `dataset.*`, `evaluation.*` and `neo4j_db` imports resolve. In PyCharm,
use "Module name" instead of "Script path" in run configurations.

## Quick start

With the committed data, only the Neo4j database and the embeddings need to be rebuilt:

```bash
uv run python -m dataset.graph.load_graph          # stage 4
uv run python -m dataset.corpus.embed_corpus       # stage 6, calls the OpenAI embeddings API
uv run python -m dataset.corpus.load_embeddings    # stage 7
uv run python -m evaluation.generate_answers
uv run python -m evaluation.evaluate
```

## Part 1: dataset

Stages must be run in this order; each one reads the output of the previous.

| # | Command | Reads | Writes | Needs |
|---|---------|-------|--------|-------|
| 1 | `uv run python -m dataset.collect.generate_locks` | `[apps]` in `dataset.toml` | `data/locks/*.txt` | network (PyPI) |
| 2 | `bash dataset/collect/make_pip_reports.sh` | `data/missing_requirements.txt` | `data/pip_reports/*.json` | network (PyPI) |
| 3 | `uv run python -m dataset.graph.build_graph` | locks, pip reports | `data/processed/graph.json` | network (deps.dev, OSV) |
| 4 | `uv run python -m dataset.graph.load_graph` | `graph.json` | Neo4j graph, `data/processed/neo4j_schema.txt` | Neo4j |
| 5 | `uv run python -m dataset.corpus.build_corpus` | `graph.json` | `data/processed/corpus.jsonl` | — |
| 6 | `uv run python -m dataset.corpus.embed_corpus` | `corpus.jsonl` | `data/processed/embeddings_<model>.jsonl` | OpenAI API |
| 7 | `uv run python -m dataset.corpus.load_embeddings` | corpus, embeddings | `:Document` nodes, vector and full-text indexes in Neo4j | Neo4j |
| 8 | `uv run python -m dataset.questions.ground_truth` | `graph.json` | `data/processed/ground_truth.jsonl` | — |
| 9 | `uv run python -m dataset.questions.generate_questions` | `graph.json`, ground truth, `questions/annotations.json` | `data/processed/questions/questions.jsonl` | — |
| – | `uv run python -m dataset.data_statistics` | graph, ground truth, corpus, questions | `dataset/stats/` | — |

### 1. Generate locks — `collect/generate_locks.py`

For every application in `[apps]` of `dataset/dataset.toml`, passes `name==version` to `uv pip compile` on stdin
and writes the resolved lock to `data/locks/<name>.txt`. Resolution is reproducible: it uses only
releases published before `freeze_date` and targets `python_version` / `python_platform`,
all from the same file. To add or remove an application, edit `[apps]` and rerun this stage.

### 2. Pip reports for missing requirements — `collect/make_pip_reports.sh`

Some package versions have no requirement data on deps.dev. For each one listed in
`data/missing_requirements.txt` (`name==version` per line), the script asks pip for
the package metadata (nothing is installed) and saves it to `data/pip_reports/`.
`extract_dependencies.py` uses these reports as a fallback.

This step only needs rerunning when `missing_requirements.txt` changes. If stage 3
reports `no requirement found in deps.dev or pip reports` for some edge, add the source
package to `missing_requirements.txt`, rerun this step, then rerun stage 3.
The `--python 3.10` in the script must match `python_version` in `dataset.toml`.

### 3. Build the graph — `graph/build_graph.py`

Parses every lock file into packages and `DEPENDS_ON` edges
(`collect/extract_dependencies.py`, using deps.dev requirements or the pip reports),
fetches advisories for every package version from deps.dev and OSV
(`collect/extract_vulnerabilities.py`), merges duplicate advisories by alias and drops
withdrawn ones. The result is `data/processed/graph.json` with `packages`, `depends_on`,
`vulnerabilities`, `affected_by` and `errors`. The final printout shows the counts;
`errors` should be 0.

### 4. Load the graph into Neo4j — `graph/load_graph.py`

**Wipes the database**, then loads `graph.json`:

- nodes: `PackageVersion` (applications also get `Application`), `Vulnerability`
- relationships: `DEPENDS_ON {requirement, resolved_in}`, `AFFECTED_BY {fixed_in}`

`resolved_in` lists the applications whose installation contains the edge: a dependency path
counts for an application only if every edge on it lists that application.

It then checks the database against `graph.json` (node and edge counts, reachable
application–vulnerability pairs, a few known edge cases) and exits with an error on
any mismatch. Finally it saves the graph schema to `data/processed/neo4j_schema.txt`
for Text2Cypher prompts.

### 5. Build the text corpus — `corpus/build_corpus.py`

Turns every package and vulnerability in `graph.json` into one plain-text document
(dependencies, dependents, advisories with fixed versions, advisory details) and writes
them to `data/processed/corpus.jsonl`.

### 6. Embed the corpus — `corpus/embed_corpus.py`

Embeds every document with `MODEL` (OpenAI `text-embedding-3-small`) and writes
`data/processed/embeddings_<model>.jsonl` (about 35 MB, not committed). Changing `MODEL`
produces a new file, so embeddings from different models can live side by side.

### 7. Load embeddings into Neo4j — `corpus/load_embeddings.py`

Requires stage 4 to have run. Attaches each document's text and embedding to its node,
adds the `Document` label, (re)creates the `document_embeddings` cosine vector index and the
`document_text` full-text index, verifies that every document found its node, and runs a test
search on both indexes.

### 8. Ground truth — `questions/ground_truth.py`

Writes one line per (application, advisory) pair where the application really contains an
affected package version (reachable through its own `resolved_in` edges): the affected packages,
the shortest dependency depth and path, and per package the remediation — the smallest fixed
version above the installed one, and whether it is an `upgrade`, `blocked` (a parent's version
range excludes it, listed in `blocked_by`) or `no_fix`.

### 9. Questions — `questions/generate_questions.py`

Generates questions from four templates, each with two phrasings:

| Type | Question | Answer field |
|------|----------|--------------|
| S1 | Is {app} affected by {advisory}? | `affected` |
| S2 | Which applications are affected by {advisory}? | `applications` |
| T1 | What workaround does advisory {advisory} suggest? | `response` (free text) |
| M1 | {app} contains a package with the vulnerability "{description}". What should it upgrade, and what can it do until then? | `upgrades`, `workaround` |

- S1 "yes" and S2 questions are sampled evenly across dependency depths. S1 "no" questions are
  hard cases only: the affected version is reachable only through another application's edges
  (`sibling`), or the application has the package in a version the advisory does not affect
  (`other_version`).
- T1 uses advisories with a usable workaround section in their details.
- M1 describes the vulnerability by its advisory title (`exact`) for half the questions and by a
  hand-written rephrasing (`rephrased`) for the other half. Rephrasings live in
  `questions/annotations.json` under `M1_rephrased`; missing ones are written to
  `questions/to_review.jsonl` to be filled in.

Every question carries its label, a reference answer and the ids of the documents needed to answer
it (`reference_context_ids`). Questions are split into `dev` and `test`. Sampling is seeded, so
reruns on the same inputs give the same questions.

### Statistics — `data_statistics.py`

Writes dataset statistics (installation sizes, pairs by depth, question counts, …) to
`dataset/stats/statistics.json` with two charts.

## Part 2: evaluation

Settings are in `evaluation/config.toml`. All systems answer with the same model
(the newest run: `gpt-6-luna` without reasoning, an earlier one: `gpt-4.1-mini`; temperature 0)
in the same structured format (`evaluation/models.py`) and under the same prompt rules
(`evaluation/common.py`).

### Systems

- **Vector RAG** (`vectorrag/main.py`) — runs the vector and the full-text index, min-max
  normalizes each list and fuses them with `vector_weight`, and passes the top `top_k` documents
  to the LLM.
- **Text2Cypher** (`text2cypher/main.py`) — the LLM writes a Cypher query from the graph schema
  and examples; queries with write clauses are rejected; on an error the query is retried
  `max_retries` times with the error shown. The result rows are passed to the answering step.
- **Hybrid GraphRAG** (`graphrag/main.py`) — the Vector RAG search, plus graph facts: from every
  advisory and package among the hits, the graph is followed to every application that contains
  it, with its shortest dependency chain, fixed versions and parents' version ranges.

Each system can be run on its own to print its answers for the configured split:

```bash
uv run python -m evaluation.vectorrag.main
uv run python -m evaluation.text2cypher.main
uv run python -m evaluation.graphrag.main
```

### Generate answers — `generate_answers.py`

```bash
uv run python -m evaluation.generate_answers
```

Runs every system in `[comparison] systems` on every question of `[questions] split` and writes
`evaluation/results/<split>/<timestamp>/<system>.jsonl` with the answer, structured prediction,
retrieved contexts, tokens and timings, plus `meta.json` (start time, git commit, config).
An exception (database down, API limit) stops the run instead of being recorded as an answer.

### Evaluate — `evaluate.py`

```bash
uv run python -m evaluation.evaluate
```

Scores the newest run and writes `evaluation.json` next to it:

- **answer correctness** for S1, S2 and M1, checked exactly against the labels (M1 also reported
  without the `blocked_by` check), S2 precision and per-application recall;
- **free-text correctness** (T1, M1 workaround) and **faithfulness**, judged by RAGAS with
  `gpt-6.2-sol`; scores are cached in the run folder in one file per judge (`judge_<model>.json`),
  so reruns only judge what is missing;
- **context recall** and **complete context**: the share of the reference ids among the retrieved ids,
  and whether all of them were retrieved; where several equally short dependency chains exist, the
  one that matches the retrieved ids best counts (T1 and `sibling` questions are not measured);
- cost, tokens and latency per question type, and all metrics by dependency depth;
- 95% confidence intervals (Wilson for yes/no measures, percentile bootstrap for scores), and paired
  exact McNemar tests between systems with Holm correction.

### Fusion comparison — `compare_fusion.py`

```bash
uv run python -m evaluation.compare_fusion
```

Retrieval only, no answer generation: compares three ways of merging the vector and keyword lists
(LangChain's naive hybrid, weighted reciprocal rank fusion, min-max weighted sum) over candidate
counts and weights, by recall and precision against the reference context ids. The best setting
per method is picked by dev recall and reported on test. This is how `candidates` and `vector_weight`
in `config.toml` were chosen. Needs Neo4j and the OpenAI API (the questions are embedded for the
vector search).

### Results

Answer correctness on the test split, for `gpt-6-luna` (run `2026-12-22T13-43-12`) /
`gpt-4.1-mini` (run `2026-12-08T16-11-25`):

| System | S1 (n=61) | S2 (n=30) | M1 (n=29) |
|--------|-----------|-----------|-----------|
| Vector RAG | 0.54 / 0.69 | 0.33 / 0.43 | 0.59 / 0.45 |
| Text2Cypher | 0.92 / 0.97 | 1.00 / 1.00 | 0.66 / 0.48 |
| Hybrid GraphRAG | 0.79 / 0.90 | 1.00 / 1.00 | 0.83 / 0.69 |

Both runs are scored by `gpt-6.2-sol`. The `meta.json` of the `gpt-4.1-mini` run still names
`gpt-4.1`, the judge configured at the time; the run was judged again later.

See `evaluation.json` in the run folders for confidence intervals and every other metric.

## Data sources

Package requirements and advisory records were retrieved through the
[deps.dev API](https://docs.deps.dev/api/v3/) and [OSV.dev](https://osv.dev). The advisory texts
in `dataset/data/processed/` and `evaluation/results/` come from the following databases, all
published under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/):

- [GitHub Advisory Database](https://github.com/github/advisory-database): GHSA records, 524 of the 542 vulnerabilities
- [Python Packaging Advisory Database](https://github.com/pypa/advisory-database): PYSEC records
- [OSS-Fuzz vulnerabilities](https://github.com/google/oss-fuzz-vulns): OSV records

`graph.json` keeps the titles and details as retrieved; the corpus, the questions and the results
reformat or excerpt them (for example, workarounds without links to patches).
