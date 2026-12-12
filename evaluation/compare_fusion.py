"""Compare ways of merging the vector and keyword result lists, by retrieval only (no answer generation).

Both searches run once per question and candidate count, as the systems run them (the vector index is approximate,
so the first 10 of 100 hits are different from a 10-hit query). For each fusion method, the setting with the best
dev macro recall is chosen and reported on test.

Methods:
  naive: LangChain Neo4jVector hybrid: divide each list by its best score, keep a document's higher score
            (a copy, since LangChain's runs its own searches; same top 10 documents on all questions at n=10)
  RRF: LangChain's EnsembleRetriever weighted reciprocal rank fusion: sum of weight / (c + rank)
  min-max: Vector RAG: min-max normalize each list, weighted sum

Metrics (higher is better), averaged per question type and then over the types (macro):
  recall: share of the reference-context ids among the top_k documents (as RAGAS IDBasedContextRecall); where
            several equally short chains exist, the one that matches the documents best is the reference
  precision: share of the top_k documents that are reference-context ids (as RAGAS IDBasedContextPrecision)
  ranked: precision@k averaged over the ranks k that hold a reference-context id (RAGAS context precision,
            with "is the id a reference-context id" as the relevance verdict instead of an LLM)
  advisory: share of questions whose advisory is among the top_k documents (the starting point for GraphRAG)
"""
import json
from collections import defaultdict
from itertools import product
from statistics import mean

from langchain_classic.retrievers.ensemble import EnsembleRetriever
from langchain_core.documents import Document
from langchain_neo4j.vectorstores.neo4j_vector import remove_lucene_chars

from dataset.config import GRAPH_PATH, GROUND_TRUTH_PATH
from dataset.corpus.embed_corpus import EMBEDDER
from dataset.questions.graph_paths import own_children, shortest_paths
from evaluation.common import CONFIG, ROOT
from evaluation.vectorrag.main import min_max
from neo4j_db import Neo4jConnection

S = CONFIG['retrieval']
TOP = S['top_k']
CANDIDATES = [10, 20, 50]
WEIGHTS = [round(w / 10, 1) for w in range(11)]   # vector weight; the keyword list gets 1 - weight
RRF_C = [1, 5, 10, 20, 60]


def search_lists(graph, question: str) -> dict[int, tuple[list[dict], list[dict]]]:
    """Candidate count -> (vector hits, keyword hits)."""
    params = {'vector': EMBEDDER.embed_query(question), 'words': remove_lucene_chars(question)}
    return {k: (graph.query(f"""
                    CALL db.index.vector.queryNodes('{S['index_name']}', $k, $vector) YIELD node, score
                    RETURN node.id AS id, score""", params={**params, 'k': k}),
                graph.query(f"""
                    CALL db.index.fulltext.queryNodes('{S['keyword_index_name']}', $words, {{limit: $k}})
                    YIELD node, score RETURN node.id AS id, score""", params={**params, 'k': k}))
            for k in CANDIDATES}


# every fusion takes (vector rows, keyword rows, vector weight, RRF constant) and returns the top_k document ids
def naive(vector, keyword, w, c):
    scores = {}
    for rows in (vector, keyword):
        for r in rows:
            scores[r['id']] = max(scores.get(r['id'], 0.0), r['score'] / rows[0]['score'])
    return sorted(scores, key=scores.get, reverse=True)[:TOP]


def rrf(vector, keyword, w, c):
    ensemble = EnsembleRetriever.model_construct(retrievers=[], weights=[w, 1 - w], c=c, id_key='id')
    docs = ensemble.weighted_reciprocal_rank(
        [[Document('', metadata={'id': r['id']}) for r in rows] for rows in (vector, keyword)])
    return [d.metadata['id'] for d in docs[:TOP]]


def min_max_sum(vector, keyword, w, c):
    scores = defaultdict(float)
    for rows, share in [(vector, w), (keyword, 1 - w)]:
        for i, s in min_max(rows).items():
            scores[i] += share * s
    return sorted(scores, key=scores.get, reverse=True)[:TOP]


def references(q: dict, own: dict, pairs: dict) -> list[set[str]]:
    """Every valid reference context: the advisory, blockers and one equally short chain per application."""
    if q['id'].startswith('T1') or q.get('negative_kind') == 'sibling':  # no chain to choose from
        return [set(q['reference_context_ids'])]
    if q.get('negative_kind') == 'other_version':  # the chain leads to the version the application does contain
        options = [shortest_paths(q['app'], lambda n: own[(q['app'], n)], [q['reference_context_ids'][-1]])]
    else:
        found = [pairs[(app, q['advisory'])]
                 for app in (q['label']['applications'] if q['id'].startswith('S2') else [q['app']])]
        options = [shortest_paths(p['app'], lambda n: own[(p['app'], n)], p['packages']) for p in found]
    fixed = {q['advisory']} | {b['parent'] for u in q['label'].get('upgrade', []) for b in u['blocked_by']}
    return [fixed.union(*combo) for combo in product(*options)]


def recall(got, ref):
    return len(set(got) & set(ref)) / len(set(ref))


def precision(got, ref):
    return len(set(got) & set(ref)) / len(set(got))


def ranked_precision(got, ref):
    hits = [d in ref for d in got]
    return sum(sum(hits[:i + 1]) / (i + 1) for i, hit in enumerate(hits) if hit) / sum(hits) if any(hits) else 0.0


METHODS = {   # name -> (fusion, settings tried as (candidates, w, c))
    'naive (LangChain hybrid)': (naive, list(product(CANDIDATES, [None], [None]))),
    'RRF (LangChain Ensemble)': (rrf, list(product(CANDIDATES, WEIGHTS, RRF_C))),
    'min-max (Vector RAG)': (min_max_sum, list(product(CANDIDATES, WEIGHTS, [None]))),
}


def evaluate(questions, lists, refs, fuse, setting) -> dict[str, float]:
    """Macro recall, precision and advisory hit rate: mean per question type (id prefix, e.g. S1), then over types."""
    n, w, c = setting
    per_type = defaultdict(lambda: defaultdict(list))
    for q in questions:
        got = fuse(*lists[q['id']][n], w, c)
        ref = max(refs[q['id']], key=lambda r: recall(got, r))
        scores = per_type[q['id'][:2]]
        scores['recall'].append(recall(got, ref))
        scores['precision'].append(precision(got, ref))
        scores['ranked'].append(ranked_precision(got, ref))
        scores['advisory'].append(q['advisory'] in got)
    return {m: mean(mean(scores[m]) for scores in per_type.values()) for m in scores}


def main():
    questions = list(map(json.loads, (ROOT / CONFIG['questions']['path']).open()))
    dev = [q for q in questions if q['split'] == 'dev']
    test = [q for q in questions if q['split'] == 'test']
    graph = Neo4jConnection(refresh_schema=False).graph
    lists = {q['id']: search_lists(graph, q['user_input']) for q in questions}
    own = own_children(json.loads(GRAPH_PATH.read_text()))
    pairs = {(p['app'], p['vulnerability']): p for p in map(json.loads, GROUND_TRUTH_PATH.open())}
    refs = {q['id']: references(q, own, pairs) for q in questions}

    print(f'Setting chosen by recall on {len(dev)} dev questions, scored on {len(test)} test questions\n')
    print(f"{'method':26} {'setting':16} recall  precision  ranked  advisory")
    for name, (fuse, settings) in METHODS.items():
        best = max(settings, key=lambda s: evaluate(dev, lists, refs, fuse, s)['recall'])
        score = evaluate(test, lists, refs, fuse, best)
        setting = ' '.join(f'{k}={v}' for k, v in zip('nwc', best) if v is not None)
        print(f"{name:26} {setting:16} {score['recall']:.3f}   {score['precision']:.3f}      {score['ranked']:.3f}   {score['advisory']:.3f}")


if __name__ == '__main__':
    main()
