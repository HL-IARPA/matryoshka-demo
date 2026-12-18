"""Verify the graph inventories and saved workbench cases, separately from the paired test."""
import argparse
import base64
from collections import Counter, defaultdict
import csv
import gzip
from hashlib import sha256
import json
import subprocess
from pathlib import Path

from benchmark import ROOT, require

SITE = ROOT.parents[1] / "site"
PUBLICATION = "0c10f23b68b298ae0bc91a4a8dd83b2b8334904762a47c52067c4b01924778f2"
# Case label, candidate count and top evidence class for the selected reading.
EXAMPLES = {
    "narrative_cib_revision_50e63144067940b5debe3fea": ("El Salvador", 1, 1),
    "narrative_cib_revision_3eea5176c0eab4abfb6452a4": ("South Vietnam", 2, 1),
    "cloze_b21532a82eb03af320f59ba9": ("Honduras", 2, 2),
    "narrative_cib_revision_ac39b62cbc7070a340c5d62d": ("Panama", 3, 1),
    "refine_cib_h_independent_nuclear_security_v1": ("France", 0, None),
}


# Public PDF hashes, physical page, and visible boundaries only. No comparison keys in the demo.
PAGES = {
    "El Salvador": ("eedd7741758953ec83a3c140828e67fd486af4529514ebcecf36a4d4870fc7d3", 12,
                       "activity among the ", " Salvadoran peasants"),
    "South Vietnam": ("d8d8108d901e5f835ef92af2bb5dafc6db4bd65db531ccd2fd65455109b2fb5f", 16,
                         "reorganization prompted ", " to express doubt"),
    "Honduras": ("de1ed077a1fffcb68cf3f501cb6091be6beaac42969a25763293ad911237a8e0", 14,
                    "Colonel Oswaldo Lopez, the ", " defense minister"),
    "Panama": ("ad8d4ecdbd57629112ef75fb97d91237a57cbdd58e3dda7b372491141ec7ec76", 22,
                  "powerful opposition politicians ", " who are trying to oust"),
}


def references(path):
    keys = json.loads(path.read_bytes())
    require(keys.keys() == PAGES.keys(), "Expected a reference for each of the four redaction cases")
    for label, (digest, page, left, right) in PAGES.items():
        file = SITE.parent / "datasets/cib/source-pdfs" / (digest + ".pdf")
        pdf = checked(file.read_bytes(), digest)
        raw = subprocess.check_output(["pdftotext", "-f", str(page), "-l", str(page), "-", "-"], input=pdf)
        text = " ".join(raw.decode().split())
        require(keys[label] and text.count(left) == 1 and text.count(right) == 1 and
                text.count(left + keys[label] + right) == 1, f"Check later wording: {label}")
        print(f"{label}: later PDF p. {page} verified")


def checked(data, digest):
    require(sha256(data).hexdigest() == digest, "Digest mismatch")
    return data


def check_quote(run, q):
    page = run["sources"][q["canonical_page_id"]]
    checked(page["text"].encode(), page["raw_text_sha256"])
    require(page["permitted"] and page["visibility"] == "earlier" and
            q["date"] <= run["condition"]["case"]["date"] and
            all(page[key] == q[key] for key in ("document_id", "date", "earlier_page")) and
            page["source_sha256"] == q["page_sha256"] and
            0 <= q["start"] < q["end"] <= len(page["text"]) and
            page["text"][q["start"]:q["end"]] == q["text"], "Unverified quotation")


def saved_cases():
    path = SITE / "data/fresh-saved-v1/publications" / (PUBLICATION + ".json")
    entries = json.loads(checked(path.read_bytes(), PUBLICATION))["entries"]
    for key, (label, count, top_class) in EXAMPLES.items():
        entry, = [e for e in entries if e["case"]["case_id"] == key]
        ref = entry["wire_ref"]
        wire = json.loads(checked((SITE / ref["path"]).read_bytes(), ref["sha256"]))
        compressed = checked(base64.b64decode(wire["payload"], validate=True), wire["payload_sha256"])
        run = json.loads(checked(gzip.decompress(compressed), wire["decoded_sha256"]))
        require(run["condition"]["case"] == entry["case"], "Saved case changed")
        method = run["condition"]["source_method"]
        if count:
            reading, = [r for r in method["readings"] if r["reading"]["id"] == method["selected_reading_id"]]
            ranked = sorted(reading["candidates"], key=lambda c: c["rank"])
            require([c["rank"] for c in ranked] == list(range(1, count + 1)) and
                    ranked[0]["evidence_class"] == top_class, "Ranking changed")
            for c in ranked:
                check_quote(run, c["source"]["citation"])
            print(label + ": " + " | ".join(c["fill"] for c in ranked))
        else:
            result, = method["digest"]["input"]["current_result"]["components"]
            require(result["decision"] == "SOURCE_VIEWS_RECORDED" and
                    {a["direction"] for a in result["accounts"]} >= {"SUPPORT", "OPPOSE"}, "Changed decision")
            for direction, date, page in (("SUPPORT", "1958-06-20", 16), ("OPPOSE", "1957-04-23", 5)):
                quote, = [e["citation"] for a in method["atoms"] for e in a["evidence"]
                          if e.get("effective_direction") == direction and e.get("citation")
                          and e["citation"]["date"] == date and e["citation"]["earlier_page"] == page]
                check_quote(run, quote)
                print(f"{label}: {direction} {date} p. {page}")


def bulletins():
    entries = json.loads((SITE / "data/api-index.json").read_bytes())["entries"]

    def record(route):
        ref = entries[route]
        wire = checked((SITE / ref["path"]).read_bytes(), ref["wire_sha256"])
        return json.loads(checked(gzip.decompress(wire), ref["sha256"]))

    viewer = record("/api/graph-v4-viewer?corpus=cib")
    route = viewer["asset_base"] + viewer["comparison_asset"]
    require(entries[route]["sha256"] == viewer["comparison_sha256"], "Comparison changed")
    graph = record(route)
    require(all(graph[k] == viewer[k] for k in ("graph_run_id", "hierarchy_run_id")), "Wrong graph")
    for edition, expected in (("current_earlier", (214704, 354791)), ("current_later", (296240, 491889))):
        stats = graph["views"][edition]["metrics"]
        counts = stats["semantic_nodes"], stats["explicit_semantic_edges"]
        require(stats["documents"] == viewer["documents"] == 3009 and
                sum(stats["node_type_counts"].values()) == counts[0] and counts == expected, "CIB counts changed")
        print(f"CIB {edition}: 3,009 documents; {counts[0]:,} nodes; {counts[1]:,} links")


def iran(folder):
    def rows(file):
        opener = gzip.open if file.suffix == ".gz" else open
        with opener(file, "rt", encoding="utf-8", newline="") as stream:
            yield from csv.DictReader(stream)

    labels = {r["doc_id"]: r["origclass"] for r in rows(folder / "retrieval_graph/documents.csv")}
    require(Counter(labels.values()) == {"SECRET": 667, "CONFIDENTIAL": 1756, "LIMITED OFFICIAL USE": 422,
                                         "UNCLASSIFIED": 425}, "Cable markings changed")
    provenance = defaultdict(set)
    for r in rows(folder / "graph/provenance_links.csv"):
        provenance[r["node_id"]].add(labels[r["doc_id"]])
    for name, ext, expected in (("graph", "", (87490, 190000, 17176, 42215)),
                                ("retrieval_graph", ".gz", (110844, 385574, 22534, 84070))):
        nodes = {}
        for r in rows(folder / name / ("nodes.csv" + ext)):
            key = r["node_id"]
            require(key not in nodes, "Duplicate node")
            nodes[key] = provenance[key].copy()
            doc = r["doc_id"] or (r["label"] if r["node_type"] == "Document" else "")
            if doc:
                nodes[key].add(labels[doc])
        links = Counter()
        for r in rows(folder / name / ("edges.csv" + ext)):
            marking = labels[r["doc_id"]]
            links[marking] += 1
            for end in ("source_node_id", "target_node_id"):
                nodes[r[end]].add(marking)
        counts = len(nodes), links.total(), sum(s == {"SECRET"} for s in nodes.values()), links["SECRET"]
        require(all(nodes.values()) and counts == expected, "Iran inventory changed")
        print(f"Iran {name}: nodes, links, SECRET-only nodes, SECRET links: {counts}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iran", type=Path, help="Private iran_full_unredacted graph directory")
    parser.add_argument("--references", type=Path, help="Private redaction reference JSON; requires pdftotext")
    args = parser.parse_args()
    bulletins()
    saved_cases()
    if args.references:
        references(args.references)
    if args.iran:
        iran(args.iran)
