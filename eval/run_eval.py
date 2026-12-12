import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent.agent import run_agent

def score_answer(answer: str, item: dict) -> int:
    text = answer.lower()
    hits = sum(str(term).lower() in text for term in item["must_mention"])
    misses = sum(str(term).lower() in text for term in item["must_not_mention"])
    return hits - misses

def run_eval() -> list[dict]:
    questions = json.loads((ROOT / "eval" / "questions.json").read_text(encoding="utf-8"))
    rows = []
    for item in questions:
        for use_kg in (True, False):
            result = run_agent(item["question"], use_kg=use_kg)
            # A no-KG LLM baseline is not configured in this local prototype.
            score = score_answer(result["answer"], item) if use_kg else None
            rows.append({
                "id": item["id"], "type": item["type"], "mode": "kg" if use_kg else "nokg",
                "question": item["question"], "answer": result["answer"],
                "ground_truth": item["ground_truth"], "score": score,
            })
    return rows

def main() -> None:
    rows = run_eval()
    output = ROOT / "eval" / "results.csv"
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    summary = ROOT / "eval" / "summary.md"
    summary.write_text(
        "# Evaluation Summary\n\n"
        "Scores are substring diagnostics, not semantic grading. The local prototype has a "
        "deterministic KG answerer but no independent no-KG LLM baseline, so a fair "
        "with/without-KG comparison is **not available**. Blank no-KG scores are intentional.\n\n"
        "| Mode | Average diagnostic score | Questions |\n|---|---:|---:|\n"
        + "".join(_summary_row(rows, mode) for mode in ("kg", "nokg")),
        encoding="utf-8",
    )
    print(f"Wrote {len(rows)} evaluation rows")

def _summary_row(rows: list[dict], mode: str) -> str:
    mode_rows = [row for row in rows if row["mode"] == mode]
    scored = [row["score"] for row in mode_rows if row["score"] is not None]
    if not scored:
        return f"| {mode} | Not available | {len(mode_rows)} |\n"
    average = sum(scored) / len(scored)
    return f"| {mode} | {average:.2f} (diagnostic) | {len(mode_rows)} |\n"

if __name__ == "__main__":
    main()
