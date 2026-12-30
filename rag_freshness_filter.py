from dataclasses import dataclass
from datetime import date


@dataclass(frozen=True)
class DocumentChunk:
    doc_id: str
    content: str
    relevance: float
    updated_on: date
    deprecated: bool = False
    expires_on: date | None = None


def filter_and_rank_chunks(
    chunks: list[DocumentChunk],
    as_of: date,
    top_k: int = 3,
) -> list[DocumentChunk]:
    valid_chunks: list[DocumentChunk] = []

    for chunk in chunks:
        if chunk.deprecated:
            continue
        if chunk.expires_on is not None and chunk.expires_on < as_of:
            continue
        if chunk.updated_on > as_of:
            continue
        valid_chunks.append(chunk)

    valid_chunks.sort(
        key=lambda c: (
            c.relevance * 0.7 + max(0.0, 1.0 - (as_of - c.updated_on).days / 365.0) * 0.3,
            c.updated_on,
        ),
        reverse=True,
    )
    return valid_chunks[:top_k]


if __name__ == "__main__":
    today = date(2026, 12, 31)
    corpus = [
        DocumentChunk("DOC-1", "Legacy auth rule", 0.95, date(2023, 1, 10), deprecated=True),
        DocumentChunk("DOC-2", "Expired policy", 0.90, date(2025, 5, 1), expires_on=date(2026, 6, 1)),
        DocumentChunk("DOC-3", "Current API rate limit", 0.82, date(2026, 11, 20)),
        DocumentChunk("DOC-4", "Older architecture note", 0.88, date(2025, 9, 15)),
    ]

    selected = filter_and_rank_chunks(corpus, as_of=today, top_k=2)
    print(f"SELECTED: count={len(selected)}")
    for doc in selected:
        print(f"CHUNK: id={doc.doc_id} date={doc.updated_on.isoformat()}")