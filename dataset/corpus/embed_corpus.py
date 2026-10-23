import json
from dataset.config import PROCESSED_DIR, CORPUS_PATH
from langchain_huggingface import HuggingFaceEmbeddings

MODEL = 'Qwen/Qwen3-Embedding-0.6B'
EMBEDDER = HuggingFaceEmbeddings(
    model_name=MODEL,
    encode_kwargs={'normalize_embeddings': True, 'batch_size': 4},
    query_encode_kwargs={'prompt_name': 'query', 'normalize_embeddings': True},
    show_progress=True,
)
EMBEDDINGS_FILE = PROCESSED_DIR / f"embeddings_{MODEL.split('/')[-1]}.jsonl"

if __name__ == '__main__':
    documents = [json.loads(line) for line in CORPUS_PATH.open()]
    vectors = EMBEDDER.embed_documents([d['text'] for d in documents])

    with EMBEDDINGS_FILE.open('w') as f:
        for document, vector in zip(documents, vectors):
            f.write(json.dumps({'id': document['id'], 'embedding': vector}) + '\n')

    print(f"embedded {len(documents)} documents with {MODEL} ({len(vectors[0])} numbers each)")