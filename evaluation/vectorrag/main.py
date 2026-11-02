from collections import defaultdict
from typing import Any

from langchain_neo4j.vectorstores.neo4j_vector import remove_lucene_chars

from dataset.corpus.embed_corpus import EMBEDDER
from evaluation.common import RAGSystem, load_questions
from neo4j_db import Neo4jConnection


def min_max(rows: list[dict]) -> dict[str, float]:
    if not rows:
        return {}
    high, low = rows[0]['score'], rows[-1]['score']
    return {r['id']: (r['score'] - low) / (high - low) if high > low else 1.0 for r in rows}


class VectorRAGSystem(RAGSystem):
    name = 'vector_rag'
    intro = ('You answer questions about Python applications, their dependencies and security '
             'advisories, using the documents below. They describe package versions (what each '
             'directly depends on, which versions it requires, what depends on it, which advisories '
             'affect it) and advisories (affected versions, fixes, workarounds).')
    context_label = 'Documents'

    def __init__(self):
        super().__init__()
        self.graph = Neo4jConnection(refresh_schema=False).graph
        self.settings = self.config['retrieval']

    def search(self, question: str) -> list[dict]:
        params = {'k': self.settings['candidates']}
        vector = self.graph.query(f"""
            CALL db.index.vector.queryNodes('{self.settings['index_name']}', $k, $vector) YIELD node, score
            RETURN node.id AS id, node.text AS text, score
            """, params={**params, 'vector': EMBEDDER.embed_query(question)})
        keyword = self.graph.query(f"""
            CALL db.index.fulltext.queryNodes('{self.settings['keyword_index_name']}', $words, {{limit: $k}})
            YIELD node, score
            RETURN node.id AS id, node.text AS text, score
            """, params={**params, 'words': remove_lucene_chars(question)})

        weight = self.settings['vector_weight']
        scores = defaultdict(float)
        for rows, share in [(vector, weight), (keyword, 1 - weight)]:
            for id_, score in min_max(rows).items():
                scores[id_] += share * score
        texts = {r['id']: r['text'] for r in vector + keyword}
        best = sorted(scores, key=scores.get, reverse=True)[:self.settings['top_k']]
        return [{'id': id_, 'text': texts[id_], 'score': scores[id_]} for id_ in best]

    def retrieve(self, question: str) -> dict[str, Any]:
        docs = self.search(question)
        return {'context': '\n\n'.join(f"[{d['id']}]\n{d['text']}" for d in docs),
                'retrieved_context_ids': [d['id'] for d in docs],
                'retrieved_contexts': [d['text'] for d in docs]}


def main():
    system = VectorRAGSystem()
    for q in load_questions():
        result = system.query(q['user_input'])
        print(f"\n{q['id']}: {q['user_input']}\n  → {result['answer']}\n  retrieved: {result['retrieved_context_ids']}")
        print(f"  label: {q['label']}  |  reference: {q['reference_context_ids']}")


if __name__ == '__main__':
    main()
