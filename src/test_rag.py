from src.rag import KnowledgeBase


def main():
    print("\n========== SENTINEL RAG TEST ==========\n")

    knowledge = KnowledgeBase()

    queries = [
        "DDoS network traffic detection and mitigation",
        "MITRE ATT&CK network denial of service techniques",
        "Incident response procedures for network attacks",
    ]

    for query in queries:
        print(f"\nQuery: {query}")
        print("-" * 70)

        results = knowledge.retrieve(query, top_k=5)

        print("Results returned:", len(results))

        for index, item in enumerate(results, start=1):
            print(f"\nReference {index}")
            print("Source:", item.get("source"))
            print("Chunk:", item.get("chunk"))
            print("Distance:", item.get("distance"))
            print("Content:", item.get("content", "")[:400])


if __name__ == "__main__":
    main()
