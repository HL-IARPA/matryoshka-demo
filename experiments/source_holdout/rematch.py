"""Run both direct searches from frozen parses in a trusted operator package, without a model."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from audit import ARMS, TASK_MODE, archive_rows, grade
from benchmark import CORPORA, TASKS, require


def inputs(src, corpus, scratch, prepared, alias=None):
    name = "canberra" if corpus == "canb" else corpus
    graph = src / "output/knowledge_graph" / f"{name}_full_unredacted"
    tables = prepared or graph / "extraction_canonicalized"
    if alias is None:
        if corpus == "canb":
            alias = graph / "alias/corpus_entity_resource_v1.json"
        else:
            resource = "vietnam" if corpus == "viet" else corpus
            alias = src / "data/resources/_runtime_normalized" / f"{resource}_corpus_entity_resource_v1_runtime.json"
    require(alias.is_file() and not alias.is_symlink() and not tables.is_symlink(),
            f"Missing or linked inputs for {corpus}")
    required = ["chunks", "claims", "events", "relations", "entities", "kg_pseudo_chunk_components",
                "kg_pseudo_chunks", "kg_pseudo_chunks_reconstruction", "kg_pseudo_chunks_redaction",
                "kg_pseudo_chunks_claims", "kg_pseudo_chunks_contradictions"]
    require(all((tables / (n + ".csv")).is_file() for n in required), f"Incomplete tables: {tables}")
    # The matcher may write a signature cache next to its input. Never write into the archive.
    local = scratch / "extraction_canonicalized"
    local.mkdir()
    for name in [n + ".csv" for n in required] + ["alias_application_manifest.json", "runtime_state.json"]:
        path = tables / name
        require(path.is_file() and not path.is_symlink(), "Missing or linked input table or manifest")
        shutil.copyfile(path, local / name)
    require(json.loads((local / "runtime_state.json").read_bytes())["status"] == "READY", "Unprepared snapshot")
    return local, alias.resolve()


def run_pair(engine, scratch, tables, alias, row, original, scorer, indexes, differences):
    task = TASK_MODE[row["task_family"]]
    release = engine / "scripts/matryoshka_workbench/release_v0421"
    # Precompute the same unfiltered task index for BOTH arms, as in the coordinator.
    cache = scratch / (task + ".pkl")
    if task not in indexes:
        from matryoshka_v0420.corpus import CorpusIndex
        from matryoshka_v0420.semantic_resources import load_corpus_entity_resource, load_semantic_resources

        resources = load_semantic_resources(None, corpus_entity_resource=load_corpus_entity_resource(alias))
        indexes[task] = CorpusIndex.prepare_task_feature_cache(
            tables, task, cache, semantic_resource_fingerprint=resources.fingerprint)
    old_index = json.loads((original / "coordinated_release_manifest_v048.json").read_bytes())["task_feature_summary"]
    for field in ("source_table_signature", "normalization_version", "document_count"):
        if indexes[task][field] != old_index[field]:
            differences.add(field)
    run = scratch / original.name
    parse = original / "query_parse"
    require(not parse.is_symlink(), "Linked parse directory")
    (run / "query_parse").mkdir(parents=True)
    for path in parse.glob("query_*"):
        require(path.is_file() and not path.is_symlink() and path.suffix in {".csv", ".json"},
                "Unexpected parse file")
        shutil.copyfile(path, run / "query_parse" / path.name)
    common = [
        sys.executable, "-B", release / "external_query_semantic_matcher_v0_4_20.py",
        "--extraction-dir", tables, "--query-parse-dir", run / "query_parse",
        "--task-mode", task, "--retrieval-mode", "staged", "--staged-top-docs", "150",
        "--raw-use-mode", "validate", "--max-candidates-per-target", "100000",
        "--max-elapsed-seconds", "0.0", "--corpus-entity-resource", alias,
        "--decision-profile", release / "decision_profiles/default_decision_profile_v1.json",
        "--task-feature-cache", cache, "--pair-id", run.name, "--defer-pair-finalization",
    ]
    # No model switches, original command execution, inherited API keys or answer key in argv.
    env = {"PATH": os.environ["PATH"], "HOME": str(scratch), "MPLBACKEND": "Agg"}
    for arm, other in (ARMS, ARMS[::-1]):
        output = run / arm / "semantic_match_output"
        cmd = common + ["--pair-role", arm, "--output-dir", output,
                        "--paired-run-dir", run / other / "semantic_match_output"]
        if arm == "holdout":
            cmd += ["--target-doc-policy", "exclude", "--target-doc-ids", row["doc_id"]]
        proc = subprocess.run(cmd, cwd=scratch, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        require(proc.returncode == 0, f"{task}: {arm} matcher exited with code {proc.returncode}")
    # Reconciliation changes evaluation rows. Seal both scratch outputs only after that step.
    from matryoshka_v0420.contracts import finalize_output_manifest, reconcile_pair, validate_output_manifest

    outputs = [run / arm / "semantic_match_output" for arm in ARMS]
    require(reconcile_pair(*outputs, run.name)["pair_status"] == "CONTROLLED_PAIR", "Unmatched new pair")
    for output in outputs:
        sealed = finalize_output_manifest(output)
        require(validate_output_manifest(output, sealed)["state"] == "PASS", "Invalid new outputs")
    filename = "baseline/semantic_match_output/semantic_match_run_manifest_v048.json"
    before, after = [json.loads((root / filename).read_bytes()) for root in (original, run)]
    require(before["query_parse_sha256"] == after["query_parse_sha256"], "Saved parse changed")
    for section, field in (("corpus_entity_resource", "sha256"), ("decision_profile", "configured_sha256"),
                           ("semantic_resources", "fingerprint")):
        if before[section][field] != after[section][field]:
            differences.add(section)
    scores = []
    for arm in ARMS:
        new = grade(scorer, run / arm / "semantic_match_output", row, arm,
                    rematch_size=indexes[task]["document_count"])
        old = grade(scorer, original / arm / "semantic_match_output", row, arm)
        scores.append((new[3], new != old))
    return scores


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path)
    parser.add_argument("--corpus", required=True, choices=CORPORA)
    parser.add_argument("--task", choices=TASKS, help="Default: all five tasks")
    parser.add_argument("--per-task", type=int, choices=range(1, 21), default=1,
                        help="First N cases per task in archive order (default 1)")
    parser.add_argument("--prepared", type=Path, help="Alternate extraction_canonicalized directory for this collection")
    parser.add_argument("--alias", type=Path, help="Alternate runtime alias JSON, checked against the archived digest")
    parser.add_argument("--engine", type=Path, help="Separate trusted code checkout (defaults to src)")
    args = parser.parse_args()
    src = args.src.resolve()
    engine = (args.engine or src).resolve()
    sys.path.insert(0, str(engine / "scripts/matryoshka_workbench/tools"))
    import summarize_benchmark_results as scorer

    version = engine / "scripts/matryoshka_workbench/release_v0421/VERSION.json"
    require(json.loads(version.read_bytes())["semantic_matcher"] == "v0.4.20", "Use the documented engine revision")
    counts = Counter()
    indexes, differences, results = {}, set(), []
    with tempfile.TemporaryDirectory(prefix="matryoshka-") as tmp:
        scratch = Path(tmp).resolve()
        tables, alias = inputs(src, args.corpus, scratch, args.prepared, args.alias)
        for row, original in archive_rows(src):
            task = row["task_family"]
            if row["corpus"] != args.corpus or (args.task and task != args.task) or counts[task] >= args.per_task:
                continue
            results.append(run_pair(engine, scratch, tables, alias, row, original, scorer, indexes, differences))
            counts[task] += 1
    require(results, "Empty selection")
    print(f"New direct retrieval from saved parses: {args.corpus}, pairs={len(results)}")
    for arm, outcomes in zip(ARMS, zip(*results)):
        print(f"{arm}: passes={sum(p for p, _ in outcomes)}, cases with changed grades={sum(d for _, d in outcomes)}")
    if differences:
        print("Input fingerprints differ:", ", ".join(sorted(differences)))
    if differences or any(d for pair in results for _, d in pair):
        raise SystemExit("Rematch differs from the archive; do not substitute these grades.")


if __name__ == "__main__":
    main()
