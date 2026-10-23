import json
from dataset.config import CORPUS_PATH
from neo4j_db import Neo4jConnection
from dataset.corpus.embed_corpus import EMBEDDER, EMBEDDINGS_FILE, MODEL

INDEX = 'document_embeddings'
BATCH = 200

if __name__ == '__main__':
    texts = {d['id']: d['text'] for d in map(json.loads, CORPUS_PATH.open())}
    rows = [{'id': r['id'], 'text': texts[r['id']], 'embedding': r['embedding']}
            for r in map(json.loads, EMBEDDINGS_FILE.open())]
    dimensions = len(rows[0]['embedding'])

    conn = Neo4jConnection()
    graph = conn.graph
    try:
        graph.query(f'DROP INDEX {INDEX} IF EXISTS')

        for start in range(0, len(rows), BATCH):
            graph.query("""
                UNWIND $rows AS row
                MATCH (n {id: row.id})
                WHERE n:PackageVersion OR n:Vulnerability
                SET n:Document, n.text = row.text
                WITH n, row
                CALL db.create.setNodeVectorProperty(n, 'embedding', row.embedding)
                """, params={'rows': rows[start:start + BATCH]})

        graph.query(f"""
            CREATE VECTOR INDEX {INDEX} IF NOT EXISTS
            FOR (d:Document) ON d.embedding
            OPTIONS {{indexConfig: {{`vector.dimensions`: {dimensions}, `vector.similarity_function`: 'cosine'}}}}
            """)
        graph.query('CALL db.awaitIndexes(300)')

        documents = graph.query('MATCH (d:Document) WHERE d.embedding IS NOT NULL RETURN count(d) AS n')[0]['n']
        print(f"{documents} of {len(rows)} documents have text and an embedding ({MODEL}, {dimensions} numbers each)")
        if documents != len(rows):
            raise SystemExit('some documents did not find their node')

        question = 'Which packages are affected by HTTP/2 request smuggling?'
        hits = graph.query(f"""
            CALL db.index.vector.queryNodes('{INDEX}', 5, $vector) YIELD node, score
            RETURN node.id AS id, round(score, 3) AS score
            """, params={'vector': EMBEDDER.embed_query(question)})
        print(f"\ntest search: {question}")
        for hit in hits:
            print(f"  {hit['score']}  {hit['id']}")
    finally:
        conn.close()