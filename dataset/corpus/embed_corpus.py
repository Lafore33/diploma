import json
from dotenv import load_dotenv
from dataset.config import PROCESSED_DIR, CORPUS_PATH

load_dotenv()
from langchain_openai import OpenAIEmbeddings

MODEL = 'text-embedding-3-small'
EMBEDDER = OpenAIEmbeddings(model=MODEL)
EMBEDDINGS_FILE = PROCESSED_DIR / f"embeddings_{MODEL.split('/')[-1]}.jsonl"

if __name__ == '__main__':
    documents = [json.loads(line) for line in CORPUS_PATH.open()]
    vectors = EMBEDDER.embed_documents([d['text'] for d in documents])

    with EMBEDDINGS_FILE.open('w') as f:
        for document, vector in zip(documents, vectors):
            f.write(json.dumps({'id': document['id'], 'embedding': vector}) + '\n')

    print(f"embedded {len(documents)} documents with {MODEL} ({len(vectors[0])} numbers each)")