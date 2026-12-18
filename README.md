# Matryoshka

[Open the demo](https://matryoshka-demo.midllmat.com/) | [Methods and case guide (PDF)](site/docs/matryoshka-guide.pdf) | [Pages workflow](https://github.com/jimhcyang/matryoshka-demo/actions/workflows/pages.yml)

Matryoshka lets you follow an assessment back to the historical passage offered in its support. The public demo replays saved investigations of US diplomatic cables from Iran and Vietnam and Central Intelligence Bulletins (CIB). **Mosaic** checks the parts of a claim, **Hypothesis** compares attributed arguments for and against it, and **Redaction** proposes readings of missing text. A plausible reading is not necessarily what was concealed.

## Replay one case

From the repository root, with Python 3.11+ and a full checkout, run:

```sh
python3 release-tools/serve_static.py --port 8977
```

Open [the local demo](http://127.0.0.1:8977/matryoshka-demo/). Under **Central Intelligence Bulletins**, choose **Mosaic** to open **France, sovereignty and NATO**. The server binds only to loopback. Saved viewing needs no account, package installation or model call. Stop the server with Ctrl-C.

**Recorded input:** "De Gaulle opposed NATO integration of French forces and proposed political coordination among the six Common Market countries."

**Expected local verdict:** `Reconstructible`, with `2 / 2 requested facts complete`. In **Selected evidence**, open the passage about President Gronchi (7 July 1959, page 9). It says de Gaulle proposed talks among three countries and agreed at Italian insistence to include all six. That supports a *proposal*, not an agreement put into effect. The workbench also flags unfinished source assessments; they are not negative evidence.

## From source to verdict

| Stage | What happened in the recorded workflow | Where to inspect it |
| --- | --- | --- |
| Source and graph | Bulletins and cables supply dated pages or numbered sections. Extraction links observations to source text; alias decisions and graph relations make related material discoverable. A matching name or a shared graph neighborhood does not establish a fact. | [Corpus maps and saved graph versions](docs/CORPUS_RELEASES.md); **Origin** in the workbench |
| Input and scope | The planner separates the input into claims to check; for a redaction it also identifies the role of the missing words. The run's date, collection, release and origin rules determine what can count as evidence. | **Facts to look for**; [field guide (text)](site/docs/matryoshka-guide.txt) |
| Retrieval | Each claim guides a search of eligible documents and graph connections. The map links the claim to a retained quotation, not just a related document. | **Facts to evidence** and **Selected evidence** in the [hosted workbench](https://matryoshka-demo.midllmat.com/workbench-v6.html) |
| Source review and decision | Source assessments check the quotation in context for the requested actor, action, attribution and qualifications. Support, opposition and context stay distinct. The run's scoring rules produce findings or rank eligible fills; a held option gets no eligible rank. | **Mosaic findings**, hypothesis findings or redaction candidates; [scoring guide](site/docs/source-bound-scoring.md) |
| Replay and inspection | The public viewer loads saved results and source packets. Open a quotation to check its highlighted text, then compare the local verdict with the cited analyst summary. Inspecting a new graph path does not recreate an unrecorded retrieval step. | [Static replay transport](site/runtime/public-runtime.js), [packet index](site/data/api-index.json) and [local dataset mirror](datasets/) |

**For operators:** With the required source corpora and permission to process them with the selected provider, use the earlier research package's [graph manual](https://github.com/jimhcyang/matryoshka-kg-workbench/blob/main/docs/KNOWLEDGE_GRAPH_MANUAL.md) to prepare documents, extract observations, resolve aliases and build the graph, and its [workbench manual](https://github.com/jimhcyang/matryoshka-kg-workbench/blob/main/docs/MATRYOSHKA_WORKBENCH_MANUAL.md) to run and evaluate queries; these are not instructions for regenerating this saved site.

**Public replay vs. fresh processing.** The [local server](release-tools/serve_static.py) reads released files. It cannot ingest documents, rebuild the graph or run inference. A fresh run requires a separately authenticated backend, the matching source data and resource registry, and the engine dependencies. Models can plan, assess sources and write summaries. Code checks eligibility and quotations, scores evidence and orders results. The [code snapshot](site/downloads/matryoshka-code.zip) documents execution, not a hosted service. No credentials or private session history are included.

**Scoring.** Use the [implemented scoring guide](site/docs/source-bound-scoring.md) to interpret workbench scores. The [Scoring Rules memo (PDF)](docs/Matryoshka_Scoring_Rules.pdf) explains the November 2026 design, including proposed formulas and calibration steps. Each saved case retains the rules and outputs of its own run.

## Test the replay

Leave the server running. In a second shell, install the [test dependencies](requirements-dev.txt) and managed browser once in a virtual environment: `python3 -m pip install -r requirements-dev.txt` and `python3 -m playwright install chromium --only-shell`. This optional check reads only from loopback and tests the rendered verdict.

```sh
python3 - <<'PY'
from playwright.sync_api import sync_playwright

base = "http://127.0.0.1:8977"
with sync_playwright() as p:
    browser = p.chromium.launch()
    page = browser.new_page(service_workers="block")
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base + "/")
               and r.request.method in ("GET", "HEAD") else r.abort())
    page.set_default_timeout(90000)
    page.goto(base + "/matryoshka-demo/")
    corpus = page.get_by_role("navigation", name="Central Intelligence Bulletins destinations")
    corpus.get_by_role("link", name="Mosaic").click()
    case = page.locator('#case-view[aria-busy="false"]')
    case.wait_for()
    result = case.inner_text()
    for expected in ("De Gaulle opposed NATO integration of French forces and proposed political coordination among the six Common Market countries.",
                     "Reconstructible", "2 / 2 requested facts complete"):
        assert expected in result, expected
    print("Reconstructible: 2 / 2 requested facts complete")
    browser.close()
PY
```

Expected output: `Reconstructible: 2 / 2 requested facts complete`. This checks one replay; the [publication workflow](.github/workflows/pages.yml) validates the release.

## Source holdout experiment

How often could the workbench find an answer in another document? We ran 456 questions twice, first with the original source searchable and then with that document excluded. The automated check passed **432/456** with the source and **53/456** without it. A matching citation could earn a pass even when the prediction was wrong. These searches used extracted records directly, without traversing graph links.

Run `python3 -B experiments/source_holdout/benchmark.py` to recompute the totals from the public data. The [experiment guide](experiments/source_holdout/README.md) explains the scoring rule, how to inspect saved examples, and which research inputs are needed to rescore the 912 searches or run them again.

## What the results mean

Home cases were chosen after the runs. The fifteen redaction demos are not fifteen recoveries; the separate delegation case has no known answer. Scores rank suggestions, not probabilities. Three studies answer different questions:

- [31 development cases](docs/CURRENT_RELEASE.md): Five had a whole-meaning match in the primary top five, ten a whole or partial match, and one a literal recovery. These are not held-out results.
- [91 assigned development slots](https://matryoshka-demo.midllmat.com/cib-analyst.html): One retrieval recipe yielded no whole, source-qualified recovery at rank one. Two slots remained unassessed, not wrong.
- [379 slots screened for source support](https://matryoshka-demo.midllmat.com/cib-study-note.html): Nine qualified; seven runs finished. A post-run model review found no whole match directly supported by its cited passage, unlike the registered automated assessment. Screening holds do not prove absence of evidence.

Each saved run keeps its own date, release and origin rules; opening a PDF does not change them. See the [field guide](site/docs/matryoshka-guide.txt) for case-specific qualifications and the [source notices](site/NOTICES.txt) for provenance and handling labels. This repository grants no new rights to source documents.
