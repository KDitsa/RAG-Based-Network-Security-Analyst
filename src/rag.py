from pathlib import Path
import argparse
import json
import re

import chromadb
from sentence_transformers import SentenceTransformer
from pypdf import PdfReader

from .config import KNOWLEDGE_DIR, ARTIFACT_DIR


# CONFIGURATION

CHROMA_DIR = ARTIFACT_DIR / "chroma_db"
COLLECTION_NAME = "knowledge"

EMBEDDING_MODEL = "all-MiniLM-L6-v2"

CHUNK_SIZE = 1000
CHUNK_OVERLAP = 200
BATCH_SIZE = 128


# DOCUMENT LOADING

def load_text_document(path):
    return path.read_text(
        encoding="utf-8",
        errors="ignore"
    )


def load_pdf_document(path):
    reader = PdfReader(str(path))
    documents = []

    for page_number, page in enumerate(reader.pages, start=1):
        text = page.extract_text() or ""

        if text.strip():
            documents.append({
                "text": text,
                "metadata": {
                    "page": page_number
                }
            })

    return documents


# MITRE ATT&CK STIX JSON LOADING

def mitre_object_to_text(obj):
    """
    Convert a STIX object into searchable text.
    Retains technique IDs, descriptions, detection,
    mitigations, tactics and relationships.
    """

    fields = [
        "type",
        "name",
        "description",
        "external_references",
        "kill_chain_phases",
        "x_mitre_detection",
        "x_mitre_platforms",
        "x_mitre_data_sources",
        "x_mitre_permissions_required",
        "x_mitre_effective_permissions",
        "x_mitre_is_subtechnique",
        "x_mitre_shortname",
        "x_mitre_domains",
        "relationship_type",
        "source_ref",
        "target_ref",
    ]

    parts = []

    for field in fields:
        value = obj.get(field)

        if value is not None:
            if isinstance(value, (dict, list)):
                value = json.dumps(
                    value,
                    ensure_ascii=False
                )

            parts.append(f"{field}: {value}")

    # Extract MITRE technique ID where available.
    technique_id = ""

    for reference in obj.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            technique_id = reference.get("external_id", "")
            break

    if technique_id:
        parts.insert(0, f"ATT&CK ID: {technique_id}")

    return "\n".join(parts), technique_id


def load_mitre_json(path):
    """
    Load STIX bundles and convert useful ATT&CK
    objects into individual searchable documents.
    """

    with path.open("r", encoding="utf-8") as file:
        bundle = json.load(file)

    objects = bundle.get("objects", [])

    documents = []

    for obj in objects:

        object_type = obj.get("type", "unknown")
        
        if object_type not in {"attack-pattern", "course-of-action"}:
            continue

        # Ignore deprecated or revoked objects.
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        text, technique_id = mitre_object_to_text(obj)

        if not text.strip():
            continue

        name = obj.get("name", "")

        documents.append({
            "text": text,
            "metadata": {
                "object_type": object_type,
                "object_id": obj.get("id", ""),
                "technique_id": technique_id,
                "name": name[:200],
            }
        })

    return documents


def load_all_documents():
    documents = []

    supported_extensions = {
        ".md",
        ".txt",
        ".pdf",
        ".json"
    }

    for path in KNOWLEDGE_DIR.rglob("*"):

        if not path.is_file():
            continue

        if path.suffix.lower() not in supported_extensions:
            continue

        source = str(path.relative_to(KNOWLEDGE_DIR))

        try:

            suffix = path.suffix.lower()

            if suffix in {".md", ".txt"}:
                text = load_text_document(path)

                if text.strip():
                    documents.append({
                        "text": text,
                        "source": source,
                        "metadata": {}
                    })

            elif suffix == ".pdf":

                for document in load_pdf_document(path):
                    documents.append({
                        "text": document["text"],
                        "source": source,
                        "metadata": document["metadata"]
                    })

            elif suffix == ".json":

                for document in load_mitre_json(path):
                    documents.append({
                        "text": document["text"],
                        "source": source,
                        "metadata": document["metadata"]
                    })

        except Exception as error:
            print(f"Could not load {source}: {error}")

    return documents


# TEXT CHUNKING

def split_into_chunks(text):

    # Normalize excessive whitespace.
    text = re.sub(r"\s+", " ", text).strip()

    chunks = []
    start = 0

    while start < len(text):

        end = min(start + CHUNK_SIZE, len(text))

        # Prefer ending at a sentence boundary.
        if end < len(text):
            boundary = text.rfind(". ", start, end)

            if boundary > start + CHUNK_SIZE // 2:
                end = boundary + 1

        chunk = text[start:end].strip()

        if chunk:
            chunks.append(chunk)

        if end >= len(text):
            break

        start = max(end - CHUNK_OVERLAP, start + 1)

    return chunks


# KNOWLEDGE BASE

class KnowledgeBase:

    def __init__(self):

        CHROMA_DIR.mkdir(parents=True, exist_ok=True)

        self.client = chromadb.PersistentClient(
            path=str(CHROMA_DIR)
        )

        self.collection = self.client.get_or_create_collection(
            name=COLLECTION_NAME,
            metadata={"hnsw:space": "cosine"}
        )

        self.embedding_model = SentenceTransformer(
            EMBEDDING_MODEL
        )

    # INGEST DOCUMENTS

    def ingest(self, rebuild=False):

        if rebuild:

            try:
                self.client.delete_collection(
                    COLLECTION_NAME
                )
            except Exception:
                pass

            self.collection = self.client.create_collection(
                name=COLLECTION_NAME,
                metadata={"hnsw:space": "cosine"}
            )

        documents = load_all_documents()

        if not documents:
            print("No supported knowledge documents found.")
            return

        all_chunks = []
        all_ids = []
        all_metadata = []

        for document_index, document in enumerate(documents):

            chunks = split_into_chunks(document["text"])

            for chunk_index, chunk in enumerate(chunks):

                chunk_id = (
                    f"doc_{document_index}_chunk_{chunk_index}"
                )

                metadata = {
                    "source": document["source"],
                    "chunk": chunk_index,
                }

                metadata.update(document["metadata"])

                # Chroma metadata cannot contain None or
                # nested dictionaries/lists.
                metadata = {
                    key: value
                    for key, value in metadata.items()
                    if value is not None
                    and isinstance(value, (str, int, float, bool))
                }

                title = document["metadata"].get("name") or document["source"]
                chunk = f"{title}: {chunk}"
                all_chunks.append(chunk)
                all_ids.append(chunk_id)
                all_metadata.append(metadata)

        if not all_chunks:
            print("No text chunks were generated.")
            return

        # Upsert in batches to avoid excessive memory usage.
        total_added = 0

        for start in range(0, len(all_chunks), BATCH_SIZE):

            end = start + BATCH_SIZE

            chunks = all_chunks[start:end]
            ids = all_ids[start:end]
            metadata = all_metadata[start:end]

            embeddings = self.embedding_model.encode(
                chunks,
                convert_to_numpy=True,
                show_progress_bar=False
            )

            self.collection.upsert(
                ids=ids,
                documents=chunks,
                embeddings=embeddings.tolist(),
                metadatas=metadata
            )

            total_added += len(chunks)

            print(
                f"Indexed {total_added}/{len(all_chunks)} chunks"
            )

        print("\nKnowledge ingestion complete.")
        print(f"Documents extracted: {len(documents)}")
        print(f"Chunks indexed: {total_added}")
        print(f"Total stored chunks: {self.collection.count()}")

    # SEMANTIC RETRIEVAL

    def retrieve(self, query, top_k=5):

        count = self.collection.count()

        if count == 0:
            return []

        query_embedding = self.embedding_model.encode(
            [query],
            convert_to_numpy=True
        )

        results = self.collection.query(
            query_embeddings=query_embedding.tolist(),
            n_results=min(top_k, count),
            include=[
                "documents",
                "metadatas",
                "distances"
            ]
        )

        retrieved = []

        for document, metadata, distance in zip(
            results["documents"][0],
            results["metadatas"][0],
            results["distances"][0]
        ):

            retrieved.append({
                "content": document,
                "source": metadata.get("source", "Unknown"),
                "chunk": metadata.get("chunk", 0),
                "metadata": metadata,
                "distance": float(distance)
            })

        return retrieved


# COMMAND LINE INTERFACE

def main():

    parser = argparse.ArgumentParser(
        description="Sentinel RAG Knowledge Base"
    )

    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="Rebuild the knowledge base from scratch."
    )

    parser.add_argument(
        "--query",
        type=str,
        help="Search the knowledge base."
    )

    args = parser.parse_args()

    kb = KnowledgeBase()

    if args.rebuild or kb.collection.count() == 0:
        kb.ingest(rebuild=args.rebuild)

    if args.query:

        results = kb.retrieve(args.query, top_k=5)

        print("\n========== RETRIEVED KNOWLEDGE ==========")

        if not results:
            print("No matching knowledge found.")

        for index, result in enumerate(results, start=1):

            print(f"\nResult {index}")
            print(f"Source: {result['source']}")
            print(f"Chunk: {result['chunk']}")
            print(f"Metadata: {result['metadata']}")
            print(f"Distance: {result['distance']:.4f}")
            print(f"Content:\n{result['content']}")


if __name__ == "__main__":
    main()
