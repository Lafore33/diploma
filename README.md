# realDiploma

A knowledge graph of Python applications, their resolved dependencies and the known
vulnerabilities affecting them, stored in Neo4j together with text embeddings for retrieval.

## Project layout

```
realDiploma/
├── neo4j_db.py               # Neo4j connection shared by all phases (reads .env)
├── docker-compose.yaml       # local Neo4j 5 with APOC
└── dataset/                  # phase 1: building the dataset
    ├── dataset.toml          # what the dataset contains: applications, freeze date, target Python/platform
    ├── config.py             # all paths; loads dataset.toml and exposes its values
    ├── collect/              # stage 1: locks, dependencies, vulnerabilities
    ├── graph/                # stage 2: build graph.json and load it into Neo4j
    ├── corpus/               # stage 3: text corpus, embeddings, vector index
    ├── questions/            # evaluation questions generated from the graph
    └── data/
        ├── locks/            # <app>.txt, fully resolved dependency locks
        ├── missing_requirements.txt   # package versions deps.dev has no requirement data for
        ├── pip_reports/      # pip metadata for those packages (fallback source)
        └── processed/        # final outputs: graph.json, corpus.jsonl, embeddings, neo4j_schema.txt,
                              # ground_truth.jsonl, questions/
```

## Setup

1. Install dependencies:
   ```bash
   uv sync
   ```
2. Create `.env` from the template and set `NEO4J_PASSWORD`:
   ```bash
   cp .env.example .env
   ```
3. Start Neo4j (browser at http://localhost:7476, Bolt at `bolt://localhost:7689`):
   ```bash
   docker compose up -d
   ```

All commands below are run **from the project root**. Python stages are run as modules
(`python -m ...`) so that `dataset.*` and `neo4j_db` imports resolve. In PyCharm, use
"Module name" instead of "Script path" in run configurations.

## Pipeline

Stages must be run in this order; each one reads the output of the previous.

| # | Command | Reads | Writes | Needs |
|---|---------|-------|--------|-------|
| 1 | `uv run python -m dataset.collect.generate_locks` | `[apps]` in `dataset.toml` | `data/locks/*.txt` | network (PyPI) |
| 2 | `bash dataset/collect/make_pip_reports.sh` | `data/missing_requirements.txt` | `data/pip_reports/*.json` | network (PyPI) |
| 3 | `uv run python -m dataset.graph.build_graph` | locks, pip reports | `data/processed/graph.json` | network (deps.dev, OSV) |
| 4 | `uv run python -m dataset.graph.load_graph` | `graph.json` | Neo4j graph, `data/processed/neo4j_schema.txt` | Neo4j |
| 5 | `uv run python -m dataset.corpus.build_corpus` | `graph.json` | `data/processed/corpus.jsonl` | — |
| 6 | `uv run python -m dataset.corpus.embed_corpus` | `corpus.jsonl` | `data/processed/embeddings_<model>.jsonl` | embedding model (downloaded on first run) |
| 7 | `uv run python -m dataset.corpus.load_embeddings` | corpus, embeddings | `:Document` labels, embeddings and vector index in Neo4j | Neo4j |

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

It then checks the database against `graph.json` (node and edge counts, reachable
application–vulnerability pairs, a few known edge cases) and exits with an error on
any mismatch. Finally it saves the graph schema to `data/processed/neo4j_schema.txt`
for Text2Cypher prompts.

### 5. Build the text corpus — `corpus/build_corpus.py`

Turns every package and vulnerability in `graph.json` into one plain-text document
(dependencies, dependents, advisories with fixed versions, advisory details) and writes
them to `data/processed/corpus.jsonl`.

### 6. Embed the corpus — `corpus/embed_corpus.py`

Embeds every document with `MODEL` (currently OpenAI `text-embedding-3-small`, needs
`OPENAI_API_KEY` in `.env`) and writes
`data/processed/embeddings_<model>.jsonl`. Changing `MODEL` produces a new file, so
embeddings from different models can live side by side.

### 7. Load embeddings into Neo4j — `corpus/load_embeddings.py`

Requires stage 4 to have run. Attaches each document's text and embedding to its node,
adds the `Document` label, (re)creates the `document_embeddings` cosine vector index,
verifies that every document found its node, and runs a test similarity search.

## Questions

```bash
uv run python -m dataset.questions.generate_questions
```

Generates template S1 questions ("Is {app} affected by {advisory}?") from `graph.json` and
`data/processed/ground_truth.jsonl` (every affected application/advisory pair with its shortest
dependency path) and writes `data/processed/questions/questions_s1.jsonl`, split into dev and test.
"Yes" questions are sampled evenly across dependency depths; "no" questions are hard cases only:
the affected version is reachable only through another application's edges (`sibling`), or the
application has the package in a version the advisory does not affect (`other_version`).
Sampling is seeded, so reruns on the same inputs give the same questions.

## Rerunning parts of the pipeline

- Changed anything in `dataset.toml` → run everything from stage 1.
- Changed graph building logic → stages 3–7.
- Changed only corpus texts → stages 5–7.
- Changed only the embedding model → stages 6–7.
- Fresh Neo4j database with existing files → stages 4 and 7.
- Changed `graph.json` or the ground truth → regenerate the questions.
