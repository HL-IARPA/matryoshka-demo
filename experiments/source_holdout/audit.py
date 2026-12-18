"""Rescore paired outputs in a trusted research checkout. Never execute recorded commands."""
import argparse
import csv
from hashlib import sha256
import json
import re
import shlex
import sys
from collections import Counter
from pathlib import Path

from benchmark import CORPORA, EXTRA, FIELDS, PAIRS, REDACTIONS, TASKS, load, require

STUDY = "five_corpus_pair_20x5_semantic_handoff_final_v2__rephrased"
ARMS = ("baseline", "holdout")
# The feature index also retained document rows without extractable text.
INDEX_ROWS = dict(iran=3271, viet=9518, cib=2424, canb=7, fisc=9)
TASK_MODE = {**{t: t for t in TASKS}, "value_redaction": "redaction"}


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def by_id(path):
    rows = read_csv(path)
    result = {r["case_id"]: r for r in rows}
    require(len(rows) == len(result) == 456 and "" not in result, "Invalid case roster")
    return result


def flag(row, key):
    return {"True": True, "False": False}[row[key]]


def check_exclusion(output, source, corpus, arm, *, index_size=None):
    audit, = read_csv(output / "exclusion_audit_v048.csv")
    removed = int(arm == "holdout")
    expected = INDEX_ROWS[corpus] if index_size is None else index_size
    require(expected > 0, "Empty index")
    require(audit["source_table"] == "task_feature_cache" and
            audit["requested_excluded_doc_ids"].upper() == (source.upper() if removed else "") and
            int(audit["rows_before"]) == expected and int(audit["rows_removed"]) == removed and
            int(audit["rows_after"]) == expected - removed, f"Invalid {arm} exclusion")


def options(command):
    args = iter(shlex.split(command)[2:])
    result = {}
    for key in args:
        require(key.startswith("--") and key not in result, "Duplicate or invalid argument")
        result[key] = True if key == "--defer-pair-finalization" else next(args)
    return result


def verify_files(output, names):
    manifest = json.loads((output / "final_output_manifest_v0420.json").read_bytes())
    files = {item["path"]: item for item in manifest["files"]}
    require(len(files) == len(manifest["files"]) == manifest["file_count"], "Invalid output inventory")
    for name in names:
        data = (output / name).read_bytes()
        require(name in files and len(data) == files[name]["size_bytes"] and
                sha256(data).hexdigest() == files[name]["sha256"], f"Changed output: {name}")


def check_parse(run):
    folder = run / "query_parse"
    manifest = json.loads((folder / "query_parse_manifest.json").read_bytes())
    call, = read_csv(folder / "query_openai_telemetry_v0410.csv")
    require(call["model"] == manifest["model"] == "gpt-4o" and call["outcome"] == "SUCCESS" and
            sha256((run / "query_input.txt").read_bytes()).hexdigest() == manifest["query_sha256"],
            "Changed parser input or missing parser call")
    tables = manifest["table_sha256"]
    require(len(tables) == 11 and set(tables) == set(manifest["frozen_parse_contract"]["immutable_tables"]),
            "Incomplete parse")
    for name, digest in tables.items():
        require(re.fullmatch("[a-z_]+", name) and
                sha256((folder / f"query_{name}.csv").read_bytes()).hexdigest() == digest, "Changed parse table")
    return manifest["query_parse_sha256"]


def check_pair(run, row):
    parse_hash = check_parse(run)
    settings = []
    for arm, other in (ARMS, ARMS[::-1]):
        out = run / arm / "semantic_match_output"
        name = "semantic_match_run_manifest_v048.json"
        verify_files(out, [name])
        meta = json.loads((out / name).read_bytes())
        excluded = [row["doc_id"].upper()] if arm == "holdout" else []
        require(meta["pair_role"] == arm and meta["pair_id"] == run.name and
                meta["pair_status"] == meta["terminal_pair_status"] == "CONTROLLED_PAIR" and
                meta["matcher_implementation_version"] == "v0.4.20" and meta["query_parse_sha256"] == parse_hash and
                meta["effective_excluded_doc_ids"] == excluded, "Invalid archived matcher pair")
        opts = options((run / arm / "matcher.command.txt").read_text())
        require(opts.pop("--pair-role") == arm and opts["--pair-id"] == run.name, "Wrong pair")
        require(Path(opts.pop("--output-dir")).parts[-3:] == (run.name, arm, "semantic_match_output") and
                Path(opts.pop("--paired-run-dir")).parts[-3:] == (run.name, other, "semantic_match_output"),
                "Mismatched output paths")
        if arm == "holdout":
            require(opts.pop("--target-doc-policy", None) == "exclude" and
                    opts.pop("--target-doc-ids", None) == row["doc_id"], "Wrong source exclusion")
        require(not any(k.startswith("--target-doc") for k in opts), "Unexpected source rule")
        require(opts["--retrieval-mode"] == "staged" and opts["--staged-top-docs"] == "150" and
                opts["--task-mode"] == TASK_MODE[row["task_family"]] and opts["--raw-use-mode"] == "validate" and
                Path(opts["--query-parse-dir"]).parts[-2:] == (run.name, "query_parse"), "Wrong retrieval setup")
        hashes = (meta["query_parse_sha256"], meta["pair_invariant_sha256"])
        require(all(re.fullmatch("[0-9a-f]{64}", h) for h in hashes), "Missing pair hashes")
        settings.append((opts, hashes))
    require(settings[0] == settings[1], "Unmatched settings across runs")


def same_words(target, prediction, task, source):
    if task == "value_redaction":
        suffix = "@" + source
        require(target.startswith("R1=") and target.endswith(suffix) and target.count("@") == 1 and
                (not prediction or prediction.startswith("R1=")), "Unexpected slot format")
        target = target.removeprefix("R1=").removesuffix(suffix)
        prediction = prediction.removeprefix("R1=")
    words = re.findall(r"[^\W_]+", target.casefold())
    require(words, "Empty answer")
    return words == re.findall(r"[^\W_]+", prediction.casefold())


def grade(scorer, output, row, arm, *, rematch_size=None):
    path = scorer.first_runtime_eval_path(output.parent.parent, "pair", arm)
    require(path and path.parent == output, "Missing runtime evaluation")
    evidence_file = "task_evidence_units_v0413.json"
    verify_files(output, [path.name, evidence_file, "exclusion_audit_v048.csv"])
    require(isinstance(json.loads((output / evidence_file).read_bytes())["units"], list), "Invalid evidence")
    check_exclusion(output, row["doc_id"], row["corpus"], arm, index_size=rematch_size)
    evaluation = scorer.load_runtime_eval_row(path)
    require(evaluation, "Empty evaluation")
    task, gold = row["task_family"], row["ground_truth"]
    prediction = scorer.normalize_space(evaluation.get("selected_value_or_text", ""))
    decision = scorer.semantic_success(task, evaluation["semantic_status"])
    resolved = scorer.truthy(evaluation.get("all_targets_resolved", True))
    answer = resolved and scorer.relaxed_truth_match(gold, prediction)
    evidence = resolved and scorer.selected_evidence_truth_match(output, gold)
    passed = decision and (answer or evidence)
    exact = task in REDACTIONS and same_words(gold, prediction, task, row["doc_id"])
    if arm == "holdout":
        sources = evaluation["all_decision_source_doc_ids"].upper().split("|")
        require(row["doc_id"].upper() not in {s.strip() for s in sources}, "Excluded decision source")
    if rematch_size is None:
        require(prediction == scorer.normalize_space(row[arm + "_selected_value_or_text"]),
                "Prediction differs from the archive summary")
        if task == "reconstruction" and passed:
            source = row[arm + "_decision_source_doc_id"]
            require(evaluation["semantic_status"] == "RECONSTRUCTABLE_SINGLE_DOCUMENT" and source and
                    evaluation["all_decision_source_doc_ids"] == row[arm + "_all_decision_source_doc_ids"] == source,
                    "Recheck source count")
    return decision, answer, evidence, passed, exact


def archive_rows(src):
    folder = src / "output/matryoshka_workbench/benchmarks" / STUDY
    tables = folder / "summaries/analyst_report"
    cases = by_id(tables / "case_results.csv")
    rewrites = by_id(tables / "original_vs_rephrased_cases.csv")
    require(cases.keys() == rewrites.keys(), "Mismatched question sets")
    require(len({(r["corpus"], r["doc_id"]) for r in cases.values()}) == 293 and
            len({r["doc_id"] for r in cases.values() if r["corpus"] == "fisc"}) == 4 and
            len({r["query_text"] for r in cases.values()}) == 446, "Wrong source or input count")
    require(sum(flag(r, "rewrite_changed") for r in rewrites.values()) == 451 and
            sum(not flag(r, "rewrite_judge_equivalent") for r in rewrites.values()) == 12,
            "Rewrite audit changed")
    for case, row in cases.items():
        run = src / row["run_path"]
        require(run.resolve().parent == (folder / "runs").resolve() and row["run_layout"] == "pair",
                "Wrong experiment")
        meta = json.loads((run / "case_metadata_v1.json").read_bytes())
        require(all(meta[k] == row[k] for k in ("case_id", "corpus", "task_family", "doc_id",
                                                "ground_truth", "query_text")) and
                meta["target_doc_ids"] == [row["doc_id"]], "Inconsistent source or question")
        manifest = json.loads((run / "coordinated_release_manifest_v048.json").read_bytes())
        require(manifest["parser_model"] == "gpt-4o" and manifest["openai_parser_requested"] and
                row["query_text"] == (run / "query_input.txt").read_text().strip() ==
                rewrites[case]["rephrased_query"], "Mismatched input")
        task = row["task_family"]
        require(row["corpus"] in CORPORA and task in TASKS, "Unexpected group")
        if task in REDACTIONS:
            cue = "type=" if task == "value_redaction" else "approx_tokens="
            require(cue in row["query_text"], "Missing input cue")
        check_pair(run, row)
        yield row, run


def aggregate(src, scorer):
    cells = {(c, t): Counter() for c in CORPORA for t in TASKS}
    for row, run in archive_rows(src):
        task = row["task_family"]
        counts = cells[row["corpus"], task]
        counts["n"] += 1
        outcomes = []
        for arm, label in zip(ARMS, ("searchable", "excluded")):
            output = run / arm / "semantic_match_output"
            decision, answer, evidence, passed, exact = grade(scorer, output, row, arm)
            require((decision, answer, evidence, passed) == tuple(flag(row, arm + "_" + k)
                    for k in ("success", "value_truth_match", "evidence_truth_match", "grounded")),
                    "Rescoring disagrees with the saved result")
            if task in REDACTIONS:
                require(decision == bool(row[arm + "_selected_value_or_text"]), "Check nonresponse")
                counts[label + "_returned"] += decision
                counts[label + "_prediction"] += decision and answer
                counts[label + "_same_words"] += exact
            outcomes.append(passed)
        counts[PAIRS[2 * outcomes[0] + outcomes[1]]] += 1
    return cells


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path, help="Trusted operator package with scripts/ and output/")
    parser.add_argument("--csv", action="store_true", help="Print only aggregate cells instead of comparing them")
    parser.add_argument("--engine", type=Path, help="Separate trusted code checkout (defaults to src)")
    args = parser.parse_args()
    src = args.src.resolve()
    engine = (args.engine or src).resolve()
    sys.path.insert(0, str(engine / "scripts/matryoshka_workbench/tools"))
    import summarize_benchmark_results as scorer

    cells = aggregate(src, scorer)
    if args.csv:
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(FIELDS)
        for (corpus, task), counts in cells.items():
            writer.writerow([corpus, task] + ["" if k in EXTRA and task not in REDACTIONS else counts[k]
                                            for k in FIELDS[2:]])
    else:
        public = load()
        for key, counts in cells.items():
            require(all(counts[k] == public[key][k] for k in FIELDS[2:]), f"Changed totals for {key}")
        print("Verified 456 matched questions, 912 exclusion audits and grades, and 25 public cells.")


if __name__ == "__main__":
    main()
