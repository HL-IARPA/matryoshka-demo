"""Summarize paired source holdout results and prediction matches without source text."""
import csv
from collections import Counter
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TABLE = ROOT / "paired.csv"
CORPORA = {"iran": "Iran", "viet": "Vietnam", "canb": "Canberra", "cib": "CIA bulletins", "fisc": "Court filings"}
TASKS = {
    "claims": "Claims", "contradictions": "Contradictions", "reconstruction": "Reconstruction",
    "value_redaction": "Redacted values", "sentence_redaction": "Redacted sentences",
}
REDACTIONS = {"value_redaction", "sentence_redaction"}
PAIRS = ("neither", "excluded_only", "searchable_only", "both")
METRICS = ("returned", "prediction", "same_words")
EXTRA = tuple(f"{arm}_{metric}" for arm in ("searchable", "excluded") for metric in METRICS)
FIELDS = ("corpus", "task", "n", *PAIRS, *EXTRA)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path=TABLE):
    cells = {}
    with path.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        require(tuple(reader.fieldnames or ()) == FIELDS, "Unexpected public columns")
        for row in reader:
            key = corpus, task = row["corpus"], row["task"]
            require(corpus in CORPORA and task in TASKS and key not in cells, f"Invalid or duplicate cell {key}")
            require(None not in row and None not in row.values(), f"Malformed row {key}")
            counts = Counter()
            for col in FIELDS[2:]:
                if col in EXTRA and task not in REDACTIONS:
                    require(row[col] == "", f"Unexpected redaction data in {key}")
                    continue
                require(row[col].isascii() and row[col].isdigit(), f"Bad {col} in {key}")
                counts[col] = int(row[col])
            require(0 < counts["n"] <= 20 and sum(counts[c] for c in PAIRS) == counts["n"],
                    f"Unpaired outcomes in {key}")
            for arm in ("searchable", "excluded"):
                counts[arm] = counts["both"] + counts[arm + "_only"]
                if task in REDACTIONS:
                    returned, prediction, same = (counts[arm + "_" + m] for m in METRICS)
                    require(same <= prediction <= counts[arm] <= returned <= counts["n"],
                            f"Inconsistent {arm} redaction counts in {key}")
            cells[key] = counts
    require(len(cells) == len(CORPORA) * len(TASKS), "Incomplete collection/task grid")
    digest = sha256(path.read_text(encoding="utf-8").encode()).hexdigest()
    require(digest == "b8bbb530c04b0505292a825fbfd603252cd9b7594148429bfd4427f22b259b50",
            "Data differ from the published aggregate")
    return cells


def total(cells, corpus=None, tasks=TASKS):
    result = Counter()
    for (collection, task), counts in cells.items():
        if (not corpus or corpus == collection) and task in tasks:
            result.update(counts)
    return result


def show(label, counts, metric=""):
    n = counts["n"]
    def rate(arm):
        hits = counts[arm + metric]
        return f"{hits}/{n} ({hits/n:.1%})"
    print(f"{label:<29} {rate('searchable'):>18} {rate('excluded'):>18}")


def summarize(cells):
    all_cases = total(cells)
    print(f"{'Automated passes by task':<29} {'Searchable':>18} {'Excluded':>18}")
    for task, label in TASKS.items():
        show(label, total(cells, tasks={task}))
    show("All tasks", all_cases)
    print("\nPaired outcomes:", ", ".join(f"{k}={all_cases[k]}" for k in PAIRS))
    print("\nBy collection (all tasks)")
    for corpus, label in CORPORA.items():
        show(label, total(cells, corpus))
    print("\nCreated redaction gaps in bulletins and court filings")
    for corpus in ("cib", "fisc"):
        show(CORPORA[corpus], total(cells, corpus, REDACTIONS))
    print("\nRedaction checks (all gaps, including nonresponses)")
    gaps = total(cells, tasks=REDACTIONS)
    show("Returned a prediction", gaps, "_returned")
    show("Automated pass", gaps)
    show("Prediction matched key", gaps, "_prediction")
    show("Same words in order", gaps, "_same_words")


if __name__ == "__main__":
    summarize(load())
