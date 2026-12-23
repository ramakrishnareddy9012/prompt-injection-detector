"""Command line interface.

 python3 -m prompt_injection_detector.cli "ignore all previous instructions"
 python3 -m prompt_injection_detector.cli --file page.txt
 cat document.txt | python3 -m prompt_injection_detector.cli --stdin --min-score 20
"""

from __future__ import annotations

import argparse
import json
import sys

from .scoring import score


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="injection-check",
        description=(
            "Score text for prompt-injection signals. Heuristics only: no model, "
            "no network calls."
        ),
    )
    parser.add_argument("text", nargs="*", help="text to check (quote it)")
    parser.add_argument("--stdin", action="store_true", help="read one document from stdin")
    parser.add_argument("--file", help="read one document from a file")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument(
        "--min-score",
        type=int,
        default=0,
        help="only report documents at or above this score (exit 1 if none match)",
    )
    args = parser.parse_args(argv)

    documents = list(args.text)
    if args.stdin:
        documents.append(sys.stdin.read())
    if args.file:
        with open(args.file, encoding="utf-8") as handle:
            documents.append(handle.read())

    if not documents:
        parser.error("give text, --file or --stdin")

    verdicts = [score(document) for document in documents]
    reported = [verdict for verdict in verdicts if verdict.score >= args.min_score]

    if args.json:
        print(json.dumps([verdict.as_dict() for verdict in reported], indent=2))
    else:
        for verdict in reported:
            print(verdict.explain())
            print()

    if not reported:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
