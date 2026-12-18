# Source holdout: searching beyond the original document

**What changed when the document used to write a question was removed?**
For each question the September experiment searched the extracted records
twice. Both searches used the same parsed input, resources and scoring rules.
The second removed exactly one registered document ID from the task index.
Related documents, including other versions of a filing, remained searchable.
Aliases were not rebuilt. This was not a date cutoff, a held-out training set,
a graph traversal experiment or a test of the current home page.

## Public checks

From the demo repository root, Python 3.11+, no credentials or model calls:

```sh
python3 -B experiments/source_holdout/benchmark.py
python3 -B experiments/source_holdout/check_sources.py
python3 -B -m unittest discover -s experiments/source_holdout
```

- `benchmark.py` recomputes the results from [25 collection and task combinations](paired.csv).
  Each question contributes to one of four outcomes: both searches passed,
  only the source-available search passed, only the holdout passed, or neither passed.
- `check_sources.py` checks the CIB graph comparison and five saved workbench
  cases independently of the benchmark. It verifies quotation spans, prints
  ranked suggestions for four redactions and identifies the two opposing
  positions on France's nuclear deterrent. The Honduras case uses the longer
  saved input, not the shorter home page version.
- The tests check paired counts, source exclusion, ordered word matching,
  file integrity and quotation boundaries.

## Results

| September automated check | Source searchable | Source excluded |
| --- | ---: | ---: |
| All questions | 432/456 | 53/456 |
| CIA bulletin gaps only | 39/40 | 2/40 |
| Court filing gaps only | 36/37 | 26/37 |
| All created gaps | 184/190 | 30/190 |
| Prediction itself matched | 184/190 | 28/190 |
| Same words in order | 177/190 | 25/190 |

Rows overlap. Of the 456, 51 passed both searches, 381 only with the source,
two only without it and 22 neither. Four related court applications supplied
87 questions and accounted for 44 of 53 passes without the source. Every
passing reconstruction cited one document; this does not demonstrate inference
across documents.

### Questions and scoring

- Five collections: Iran and Vietnam cables (3,270 and 9,509 with text), seven
  Canberra cables, **2,424 CIA bulletins**, and eight FISC records plus a related
  memorandum. The separate [3,009-bulletin graph](../../docs/CORPUS_RELEASES.md)
  is not a substitute. The Iran and Vietnam feature indexes also retained
  rows without extractable text.
- Up to 20 questions per collection and task, 293 source documents, 456 cases
  (446 distinct prompt strings). GPT-4o rewrote 451, left five unchanged and
  flagged 12 rewrites in a separate check. All were retained. Only the
  `__rephrased` condition contributes to these totals. GPT-4o parsed the inputs; the matcher
  used staged direct search (up to 150 documents) and raw-text validation.
- Claims required direct support. Contradictions could pass on a contradiction
  or support for one side. Reconstruction required a reconstructable result.
  For redactions the researchers created gaps in the input, not the source.
  Value questions supplied a type; sentence questions gave an approximate
  length. A resolved prediction was required.
- A qualifying decision also needed the prediction **or selected evidence** to
  match the key. The [archived scoring code](https://github.com/jimhcyang/matryoshka-kg-workbench/blob/f14dde7ee5c7ac200d8c2ef79e80462cbb872502/scripts/matryoshka_workbench/tools/summarize_benchmark_results.py)
  tests normalized containment in either direction, at least 80% coverage of
  distinct key tokens, or agreement on actor, action, object and polarity.
  Evidence can rescue a wrong prediction. The stricter last row compares
  ordered prediction and key words only, removing slot metadata and ignoring
  case, punctuation and spacing. All 190 gaps count, including nonresponses.

## Authorized reproduction

The public table checks arithmetic, not source-level validity. Transfer the
restricted inputs separately through an authorized private channel; keep
evaluation keys separate from solver inputs. Set `DATA` to the trusted
read-only research package root and `ENGINE` to the checkout of
the [operator code at f14dde7](https://github.com/jimhcyang/matryoshka-kg-workbench/tree/f14dde7ee5c7ac200d8c2ef79e80462cbb872502)
(repository root, matcher v0.4.20 despite its `release_v0421`
directory). Review that code before running it. Use Python 3.11 with its
`requirements.txt`, no credentials or network, and private scratch space
outside the archive. Never publish operator logs, prompts, keys or raw runs.

```sh
python3 -B experiments/source_holdout/audit.py "$DATA" --engine "$ENGINE"
python3 -B experiments/source_holdout/check_sources.py --iran "$DATA/output/knowledge_graph/iran_full_unredacted"
python3 -B experiments/source_holdout/rematch.py "$DATA" --engine "$ENGINE" --corpus fisc --per-task 20
```

1. **Rescore the archived outputs.** Supply
   `output/matryoshka_workbench/benchmarks/five_corpus_pair_20x5_semantic_handoff_final_v2__rephrased/`
   with `summaries/analyst_report/{case_results,original_vs_rephrased_cases}.csv`
   and the intact `runs/` directories. The audit checks case, input, paired
   settings, input and parser table hashes, exclusion logs, output hashes, predictions
   and grades for all 912 searches against the 25 cells. Use `--csv` to print
   freshly aggregated rows instead. These checks test internal consistency,
   not the authenticity of an untrusted archive.
2. **Check the Iran counts.** Supply the matching `graph/` and
   `retrieval_graph/` node, edge, provenance and document tables. A node is
   SECRET-only if all its recorded sources carry that original marking.
3. **Check the four redactions against later releases.** Install Poppler's
   `pdftotext` and run `check_sources.py` with `--references /path/to/review.json`.
   Supply a private JSON object mapping `El Salvador`, `South Vietnam`,
   `Honduras` and `Panama` to the missing words. The check compares each
   transcription with its later PDF between the two visible boundaries.
   It does not change the predictions or evaluate their meaning.
4. **Run new searches from the saved parses.** Additionally supply the matching
   `output/knowledge_graph/*_full_unredacted/extraction_canonicalized/` tables
   and readiness manifests, `data/resources/_runtime_normalized/` and the
   Canberra project's `alias/corpus_entity_resource_v1.json`. The runner copies
   inputs to scratch, builds an unfiltered task index, then searches with and
   without the source. It does not regenerate prompts or call a model.
   Repeat with `--corpus iran`, `viet`, `canb`, `cib` or `fisc`. The default
   is one pair per task; use `--per-task 20` for all retained pairs in a
   collection. Use `--prepared DIR` and `--alias FILE` to point to an archived
   table directory and alias JSON without replacing any current resources.
   Changed resource fingerprints or grade components cause a
   nonzero exit. A match on those checks is not byte-for-byte equivalence.

**Reproduction status.** All archived grades and cells matched. New retrieval
with available replacement tables did **not** reproduce the archive. Canberra
gave 58/69 and 4/69 rather than 69/69 and 0/69; the court records gave 81/87
and 43/87 rather than 81/87 and 44/87. Both showed different table signatures;
Canberra also had different aliases. The first claims pair for Iran and for
Vietnam matched on grades but not table signatures or index sizes. These
comparisons do not identify a single cause. The prepared September bulletin
index was unavailable. The results above use the original searches, not
these reruns.

To generate new questions and parses instead, the operator package provides
[the original build and run workflow](https://github.com/jimhcyang/matryoshka-kg-workbench/blob/f14dde7ee5c7ac200d8c2ef79e80462cbb872502/scripts/matryoshka_workbench/tools/run_rephrase_ab_benchmark.py).
It needs approved source material, configuration, separate provider
authorization and a new experiment name. It runs both original and rewritten
inputs. New model outputs are not an exact replay.
