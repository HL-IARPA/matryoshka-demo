"""Transport-only regressions using managed Chromium and an isolated static fixture."""
from collections import Counter
from functools import partial
import gzip
import hashlib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import re
import struct
from threading import Thread
import time
from urllib.parse import urlencode, urlsplit

import pytest


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_runtime_transport", ROOT / "tools/build_runtime_transport.py")
build_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_module)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as engine:
        browser = engine.chromium.launch(headless=True)
        yield browser
        browser.close()


@pytest.fixture
def fixture_site(tmp_path):
    site = tmp_path / "site"
    (site / "runtime").mkdir(parents=True)
    (site / "runtime/public-runtime.js").write_bytes((ROOT / "site/runtime/public-runtime.js").read_bytes())
    entries = {}

    def put(key, value, *, path=None, compress=False, wire_pin=True, mime="application/json"):
        raw = value if isinstance(value, bytes) else encoded(value)
        wire = gzip.compress(raw, mtime=0) if compress else raw
        path = path or "data/packets/" + sha(wire) + (".json.gz" if compress else ".json")
        target = site / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(wire)
        entry = dict(path=path, sha256=sha(raw), encoding="gzip" if compress else "identity", mime=mime)
        if wire_pin:
            entry["wire_sha256"] = sha(wire)
        entries[key] = entry
        return raw, path

    put("/api/health", {"status": "saved"})
    report, report_path = put("/data/report-v6.json", {"case": "source-only"}, path="data/report-v6.json")
    _, graph_path = put("/api/graph-v4-viewer?corpus=cib", {"graph": "current", "nodes": [1, 2]}, compress=True)
    put("/api/graph-v4-viewer?corpus=cib&revision=study", {"graph": "archive", "nodes": [3, 4]}, compress=True)
    raw_graph, raw_path = put("/graph-assets-v4/cib/raw.json.gz", {"raw": "source", "nodes": [1, 2, 3]}, compress=True)
    put("/api/native-v6?case_id=legacy&config=llm_readings", {"legacy": True}, compress=True, wire_pin=False)
    put("/api/source-v6?case_id=empty&source_id=empty", b"")
    pdf, pdf_path = put("/api/cib-pdf?doc_id=test&release=earlier", b"%PDF-1.7\noriginal source\n", mime="application/pdf")
    entries["/api/cib-pdf?doc_id=test&release=earlier"]["transport_extension"] = {"notes": ["original"]}
    current_key = "/api/current/flow-v6?" + urlencode(sorted(dict(case_id="test", config="llm_readings",
        index_sha256="a" * 64, registry_sha256="b" * 64, resource_id="resource-test", reading="", limit="1024").items()))
    put(current_key, {"cutoff": "1959-02-17", "whole_origin_excluded": True})
    chunk = encoded(dict(version="graph-fragment-dag-chunk/1", first_id=1, fragments=[["1"]]))
    chunk_wire = gzip.compress(chunk, mtime=0)
    chunk_path = "data/dag/chunks/" + sha(chunk_wire) + ".json.gz"
    (site / chunk_path).parent.mkdir(parents=True)
    (site / chunk_path).write_bytes(chunk_wire)
    dag_raw = b'{"x":1}'
    manifest = encoded(dict(version="graph-fragment-dag/1", encoding="fragment-dag", chunks=[dict(id=0,
        first_id=1, last_id=1, encoding="gzip", path="chunks/" + sha(chunk_wire) + ".json.gz",
        decoded_bytes=len(chunk), wire_bytes=len(chunk_wire), sha256decoded=sha(chunk), wire_sha256=sha(chunk_wire))],
        assets={"root": dict(encoding="fragment-dag", sha256decoded=sha(dag_raw), decoded_bytes=len(dag_raw),
                             pieces=['{"x":', 1, '}'], dependencies=[0])}))
    (site / "data/dag/manifest.json").write_bytes(manifest)
    entries["/graph-assets-v4/cib/dag.json.gz"] = dict(path="data/dag/manifest.json", manifest_sha256=sha(manifest),
        asset="root", sha256=sha(dag_raw), encoding="fragment-dag", mime="application/json")
    index_raw = encoded(dict(version="matryoshka-public-api-index/1", entries=entries))
    (site / "data/api-index.json").write_bytes(index_raw)
    build_module.build(site)
    html = '<!doctype html><script src="runtime/public-runtime.js" data-index-sha256="' + sha(index_raw) + '"></script><body></body>'
    (site / "index.html").write_text(html)
    (site / "legacy.html").write_text(html.replace('data-index-sha256=', 'data-index="data/legacy-index.json" data-index-sha256='))
    (site / "data/legacy-index.json").write_bytes(index_raw)
    counts, state = Counter(), dict(delay={}, replace={}, content_encoding={}, cache_control={})

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self):
            path = urlsplit(self.path).path.lstrip("/")
            counts[path] += 1
            time.sleep(state["delay"].get(path, 0))
            if path in state["replace"]:
                raw = state["replace"][path]
                self.send_response(200)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            super().do_GET()

        def end_headers(self):
            path = urlsplit(self.path).path.lstrip("/")
            self.send_header("Cache-Control", state["cache_control"].get(path, "no-store"))
            encoding = state["content_encoding"].get(urlsplit(self.path).path.lstrip("/"))
            if encoding:
                self.send_header("Content-Encoding", encoding)
            super().end_headers()

        def log_message(self, *args):
            pass

    http = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(site)))
    thread = Thread(target=http.serve_forever, daemon=True)
    thread.start()
    try:
        yield dict(site=site, base="http://127.0.0.1:" + str(http.server_port) + "/", counts=counts,
                   state=state, entries=entries, index_raw=index_raw, graph_path=graph_path, raw_path=raw_path,
                   raw_graph=raw_graph, pdf=pdf, pdf_path=pdf_path, current_key=current_key,
                   ref=dict(path=report_path, sha256=sha(report), bytes=len(report)), report=report)
    finally:
        http.shutdown()
        http.server_close()
        thread.join(timeout=5)


@pytest.fixture
def page(browser, fixture_site):
    context = browser.new_context()
    page = context.new_page()
    page.goto(fixture_site["base"])
    yield page
    context.close()


def test_lazy_dispatch_and_exact_complete_ready(page, fixture_site):
    counts = fixture_site["counts"]
    assert not any(path.endswith(".gz") or "api-index" in path for path in counts)
    assert page.evaluate("async()=>await (await fetch('/api/health')).json()") == {"status": "saved"}
    assert "data/api-index.json" not in counts
    assert len([p for p in counts if p.startswith("runtime/transport/")]) == 1
    index = page.evaluate("async()=>await PublicReplay.ready")
    assert index == json.loads(fixture_site["index_raw"])
    assert "data/api-index.json" not in counts
    assert page.evaluate("PublicReplay.hasSaved('/api/health')") is True
    assert page.evaluate("PublicReplay.hasSaved('/api/health?unknown=1')") is False


def test_static_dedup_copy_and_hash_bound_size(page, fixture_site):
    ref = fixture_site["ref"]
    values = page.evaluate("""async ref=>{
      const a=await Promise.all(Array.from({length:12},()=>PublicReplay.staticBytes(ref)));
      a[0][0]=0;
      const next=await PublicReplay.staticBytes(ref);
      return [a[1][0], next[0], PublicReplay.transportStats()];
    }""", ref)
    assert values[0] == values[1] == fixture_site["report"][0]
    assert fixture_site["counts"][ref["path"]] == 1
    assert values[2]["pending"] == 0
    assert page.evaluate("""async ref=>{
      try{await PublicReplay.staticBytes({...ref,bytes:ref.bytes-1});return null;}catch(e){return e.code;}
    }""", ref) == "PUBLIC_SIZE_LIMIT"


def test_shared_abort_does_not_cancel_other_reader(page, fixture_site):
    fixture_site["state"]["delay"][fixture_site["ref"]["path"]] = 0.3
    result = page.evaluate("""async ref=>{
      const controller=new AbortController(),start=performance.now();
      const a=PublicReplay.staticBytes(ref,{signal:controller.signal}).catch(e=>[e.name,performance.now()-start]);
      const b=PublicReplay.staticBytes(ref);
      setTimeout(()=>controller.abort(),20);
      return [await a,Array.from(await b)];
    }""", fixture_site["ref"])
    assert result[0][0] == "AbortError"
    assert result[0][1] < 250
    assert bytes(result[1]) == fixture_site["report"]
    assert fixture_site["counts"][fixture_site["ref"]["path"]] == 1


def test_persistent_reload_and_corrupt_cache_recovery(page, fixture_site):
    ref = fixture_site["ref"]
    page.evaluate("async ref=>await PublicReplay.staticBytes(ref)", ref)
    page.wait_for_function("async()=>{const c=await caches.open('matryoshka-verified-transport-v1');return (await c.keys()).length===1;}")
    page.reload()
    assert bytes(page.evaluate("async ref=>Array.from(await PublicReplay.staticBytes(ref))", ref)) == fixture_site["report"]
    assert fixture_site["counts"][ref["path"]] == 1
    page.evaluate("""async()=>{
      const c=await caches.open('matryoshka-verified-transport-v1'),keys=await c.keys();
      await c.put(keys[0],new Response('corrupt',{headers:{'Content-Length':'7'}}));
    }""")
    page.reload()
    assert bytes(page.evaluate("async ref=>Array.from(await PublicReplay.staticBytes(ref))", ref)) == fixture_site["report"]
    assert fixture_site["counts"][ref["path"]] == 2


@pytest.mark.parametrize("failure", ["open", "put", "getter"])
def test_cache_denial_is_optional(browser, fixture_site, failure):
    context = browser.new_context()
    context.add_init_script("""const failure=%s;
      if(failure==='getter')Object.defineProperty(window,'caches',{get(){throw Error('storage denied')}});
      else if(failure==='open')Object.defineProperty(window,'caches',{value:{open:async()=>{throw Error('denied')}}});
      else Cache.prototype.put=async()=>{throw Error('quota')};""" % json.dumps(failure))
    page = context.new_page()
    page.goto(fixture_site["base"])
    assert bytes(page.evaluate("async ref=>Array.from(await PublicReplay.staticBytes(ref))", fixture_site["ref"])) == fixture_site["report"]
    context.close()


def test_graph_api_raw_gzip_archived_current_and_pdf(page, fixture_site):
    value = page.evaluate("""async current=>{
      const requests=['/api/graph-v4-viewer','/api/graph-v4-viewer?revision=study','/graph-assets-v4/cib/raw.json.gz',
        '/api/cib-pdf?document_id=test',current,'/graph-assets-v4/cib/dag.json.gz'];
      return Promise.all(requests.map(async key=>{const v=await PublicReplay.verified(key);
        return {decoded:Array.from(v.decoded),gzip:v.gzip,wire:Array.from(v.wire)};}));
    }""", fixture_site["current_key"])
    assert json.loads(bytes(value[0]["decoded"]))["graph"] == "current"
    assert json.loads(bytes(value[1]["decoded"]))["graph"] == "archive"
    assert bytes(value[2]["decoded"]) == fixture_site["raw_graph"]
    assert gzip.decompress(bytes(value[2]["wire"])) == fixture_site["raw_graph"]
    assert bytes(value[3]["decoded"]) == fixture_site["pdf"]
    assert json.loads(bytes(value[4]["decoded"])) == {"cutoff": "1959-02-17", "whole_origin_excluded": True}
    assert bytes(value[5]["decoded"]) == b'{"x":1}'
    assert page.evaluate("async()=>Array.from(new Uint8Array(await (await fetch('/graph-assets-v4/cib/raw.json.gz')).arrayBuffer()))")[0:2] == [31, 139]
    assert fixture_site["counts"][fixture_site["raw_path"]] == 1


def test_concurrent_verified_graph_fetches_share_wire(page, fixture_site):
    result = page.evaluate("""async()=>{
      const values=await Promise.all(Array.from({length:10},()=>PublicReplay.verified('/api/graph-v4-viewer')));
      values[0].wire[0]=0;
      return [values[1].wire[0],new TextDecoder().decode(values[1].decoded)];
    }""")
    assert result[0] == 31
    assert json.loads(result[1])["nodes"] == [1, 2]
    assert fixture_site["counts"][fixture_site["graph_path"]] == 1


def test_legacy_original_index_and_decoded_only_gzip(page, fixture_site):
    page.goto(fixture_site["base"] + "legacy.html")
    assert page.evaluate("async()=>await (await fetch('/api/native-v6?case_id=legacy')).json()") == {"legacy": True}
    assert fixture_site["counts"]["data/legacy-index.json"] == 1


def test_http_content_decoded_local_gzip(page, fixture_site):
    fixture_site["state"]["content_encoding"][fixture_site["graph_path"]] = "gzip"
    value = page.evaluate("async()=>{const v=await PublicReplay.verified('/api/graph-v4-viewer');return {httpDecoded:v.httpDecoded,decoded:new TextDecoder().decode(v.decoded)};}")
    assert value["httpDecoded"] is True
    assert json.loads(value["decoded"])["graph"] == "current"


@pytest.mark.parametrize("target", ["static", "index"])
def test_http_compressed_identity_json_keeps_original_hash_checks(page, fixture_site, target):
    path = fixture_site["ref"]["path"] if target == "static" else "data/legacy-index.json"
    raw = (fixture_site["site"] / path).read_bytes()
    fixture_site["state"]["replace"][path] = gzip.compress(raw, mtime=0)
    fixture_site["state"]["content_encoding"][path] = "gzip"
    if target == "static":
        result = page.evaluate("async ref=>Array.from(await PublicReplay.staticBytes(ref))", fixture_site["ref"])
        assert bytes(result) == raw
    else:
        page.goto(fixture_site["base"] + "legacy.html")
        assert page.evaluate("async()=>await PublicReplay.ready") == json.loads(raw)


@pytest.mark.parametrize("failure", ["missing", "corrupt"])
def test_bad_sidecars_fall_back_to_exact_original_index(page, fixture_site, failure):
    for path in (fixture_site["site"] / "runtime/transport").glob("*.gz"):
        if failure == "missing":
            path.unlink()
        else:
            path.write_bytes(b"bad gzip")
    assert page.evaluate("async()=>await (await fetch('/api/health')).json()") == {"status": "saved"}
    assert fixture_site["counts"]["data/api-index.json"] == 1
    assert page.evaluate("async()=>await PublicReplay.ready") == json.loads(fixture_site["index_raw"])


def test_index_pin_change_uses_original_not_old_shards(page, fixture_site):
    updated = json.loads(fixture_site["index_raw"])
    updated["entries"].pop("/api/health")
    raw = encoded(updated)
    (fixture_site["site"] / "data/api-index.json").write_bytes(raw)
    html = (fixture_site["site"] / "index.html").read_text().replace(sha(fixture_site["index_raw"]), sha(raw))
    (fixture_site["site"] / "index.html").write_text(html)
    page.reload()
    result = page.evaluate("async()=>await (await fetch('/api/health')).json()")
    assert result["code"] == "PUBLIC_PACKET_NOT_EXPORTED"
    assert not any(p.startswith("runtime/transport/") for p in fixture_site["counts"])


@pytest.mark.parametrize("url,code", [
    ("/api/health?unknown=1", "UNKNOWN_PARAMETER"),
    ("/api/graph-v4-viewer?revision=unknown", "INVALID_PARAMETER"),
    ("/api/graph-v4-viewer?corpus=cib&corpus=iran", "DUPLICATE_PARAMETER"),
    ("/api/native-v6?case_id=not-exported", "PUBLIC_PACKET_NOT_EXPORTED"),
    ("/api/private-model", "API_NOT_ALLOWLISTED"),
    ("https://provider.invalid/api/health", "NONLOCAL_REQUEST"),
])
def test_route_guards_do_not_gain_fallback_substitutes(page, url, code):
    result = page.evaluate("async url=>await (await fetch(url)).json()", url)
    assert result["code"] == code


def test_builder_is_exact_complete_and_reproducible(fixture_site):
    site = fixture_site["site"]
    assert build_module.build(site, check=True)["entries"] == len(fixture_site["entries"])
    text = (site / "runtime/public-runtime.js").read_text()
    pins = json.loads(re.search(r"const indexTransports = Object.freeze\((.+)\);", text)[1])
    refs = pins[sha(fixture_site["index_raw"])]["shards"]
    combined = {}
    for bucket, ref in refs.items():
        wire = (site / ref["path"]).read_bytes()
        raw = gzip.decompress(wire)
        assert sha(wire) == ref["wire_sha256"] and sha(raw) == ref["sha256"]
        entries = json.loads(raw)["entries"]
        assert all(build_module.bucket(key) == bucket for key in entries)
        assert not combined.keys() & entries.keys()
        combined.update(entries)
    assert combined == fixture_site["entries"]
    (site / "data/api-index.json").write_bytes(fixture_site["index_raw"] + b"\n")
    with pytest.raises(ValueError, match="stale"):
        build_module.build(site, check=True)


def test_memory_and_persistent_eviction_are_bounded(page, fixture_site):
    refs = []
    for index in range(35):
        raw = str(index).encode().ljust(2 * 1024 ** 2, b"x")
        path = "data/fresh-saved-v1/wire/" + sha(raw) + ".json"
        target = fixture_site["site"] / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        refs.append(dict(path=path, sha256=sha(raw), bytes=len(raw)))
    stats = page.evaluate("""async refs=>{
      for(const ref of refs)await PublicReplay.staticBytes(ref);
      const last=refs.at(-1),cache=await caches.open('matryoshka-verified-transport-v1');
      for(let i=0;i<100;i++){
        const keys=await cache.keys();
        if(keys.some(k=>new URL(k.url).searchParams.get('url').endsWith(last.path)))break;
        await new Promise(r=>setTimeout(r,20));
      }
      const keys=await cache.keys(),sizes=await Promise.all(keys.map(async k=>Number((await cache.match(k)).headers.get('Content-Length'))));
      return {...PublicReplay.transportStats(),persistentEntries:keys.length,persistentBytes:sizes.reduce((a,b)=>a+b,0)};
    }""", refs)
    assert stats["memoryEntries"] <= 16 and stats["memoryBytes"] <= 32 * 1024 ** 2
    assert stats["persistentEntries"] <= 64 and stats["persistentBytes"] <= 64 * 1024 ** 2
    assert stats["persistentEntries"] > 0


def test_failed_wire_hash_is_not_cached(page, fixture_site):
    path = fixture_site["ref"]["path"]
    fixture_site["state"]["replace"][path] = b"x" * fixture_site["ref"]["bytes"]
    code = page.evaluate("async ref=>{try{await PublicReplay.staticBytes(ref);return null;}catch(e){return e.code;}}", fixture_site["ref"])
    assert code == "INTEGRITY_FAILURE"
    assert page.evaluate("PublicReplay.transportStats().memoryEntries") == 0
    fixture_site["state"]["replace"].pop(path)
    assert bytes(page.evaluate("async ref=>Array.from(await PublicReplay.staticBytes(ref))", fixture_site["ref"])) == fixture_site["report"]
    assert fixture_site["counts"][path] == 3


def test_fixed_path_new_pin_invalidates_old_bytes(page, fixture_site):
    ref = fixture_site["ref"]
    fixture_site["state"]["cache_control"][ref["path"]] = "public, max-age=3600"
    page.evaluate("async ref=>await PublicReplay.staticBytes(ref)", ref)
    changed = encoded({"case": "different source-only result"})
    (fixture_site["site"] / ref["path"]).write_bytes(changed)
    next_ref = dict(path=ref["path"], sha256=sha(changed), bytes=len(changed))
    assert bytes(page.evaluate("async ref=>Array.from(await PublicReplay.staticBytes(ref))", next_ref)) == changed
    assert fixture_site["counts"][ref["path"]] == 2


def test_missing_web_locks_only_disables_persistent_writes(browser, fixture_site):
    context = browser.new_context()
    context.add_init_script("Object.defineProperty(navigator,'locks',{value:undefined})")
    page = context.new_page()
    page.goto(fixture_site["base"])
    result = page.evaluate("""async ref=>{
      await PublicReplay.staticBytes(ref);await PublicReplay.staticBytes(ref);
      return PublicReplay.transportStats();
    }""", fixture_site["ref"])
    assert result["memoryEntries"] == 1
    assert fixture_site["counts"][fixture_site["ref"]["path"]] == 1
    context.close()


def test_concurrent_tabs_share_bounded_persistent_storage(page, fixture_site):
    refs = []
    for index in range(80):
        raw = encoded({"static": index})
        path = "data/fresh-saved-v1/publications/" + sha(raw) + ".json"
        target = fixture_site["site"] / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        refs.append(dict(path=path, sha256=sha(raw), bytes=len(raw)))
    other = page.context.new_page()
    other.goto(fixture_site["base"])
    start = "refs=>{window.finished=(async()=>{for(const ref of refs)await PublicReplay.staticBytes(ref)})();}"
    page.evaluate(start, refs[:40])
    other.evaluate(start, refs[40:])
    page.evaluate("async()=>await window.finished")
    other.evaluate("async()=>await window.finished")
    last = [refs[39]["path"], refs[-1]["path"]]
    page.wait_for_function("""async last=>{
      const cache=await caches.open('matryoshka-verified-transport-v1'),keys=await cache.keys();
      return last.every(path=>keys.some(k=>new URL(k.url).searchParams.get('url').endsWith(path)));
    }""", arg=last)
    count = page.evaluate("async()=>{const c=await caches.open('matryoshka-verified-transport-v1');return (await c.keys()).length;}")
    assert count <= 64
    other.close()


def test_warm_scan_larger_than_memory_does_not_thrash_disk_cache(page, fixture_site):
    refs = []
    for index in range(48):
        raw = encoded({"static": index})
        path = "data/fresh-saved-v1/publications/" + sha(raw) + ".json"
        target = fixture_site["site"] / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        refs.append(dict(path=path, sha256=sha(raw), bytes=len(raw)))
    read = "async refs=>{for(const ref of refs)await PublicReplay.staticBytes(ref);return PublicReplay.transportStats();}"
    page.evaluate(read, refs)
    page.wait_for_function("()=>PublicReplay.transportStats().cacheWritesPending===0")
    page.reload()
    stats = page.evaluate(read, refs)
    assert stats["networkReads"] == 0 and stats["persistentHits"] == len(refs)
    assert all(fixture_site["counts"][ref["path"]] == 1 for ref in refs)


def test_invalid_static_namespaces_and_preaborted_requests(page, fixture_site):
    assert page.evaluate("""async ref=>{
      try{await PublicReplay.staticBytes({...ref,path:'data/untrusted.json'});return null;}catch(e){return e.code;}
    }""", fixture_site["ref"]) == "INVALID_STATIC_REFERENCE"
    assert page.evaluate("""async()=>{
      const c=new AbortController();c.abort();
      try{await PublicReplay.verified('/api/health',c.signal);return null;}catch(e){return e.name;}
    }""") == "AbortError"
    assert not any(p.startswith("runtime/transport/") for p in fixture_site["counts"])


def test_complete_candidate_dispatch_has_exact_membership_and_values():
    site = ROOT / "site"
    original = (site / "data/api-index.json").read_bytes()
    runtime = (site / "runtime/public-runtime.js").read_text()
    pins = json.loads(re.search(r"const indexTransports = Object.freeze\((.+)\);", runtime)[1])
    assert sha(original) in pins, "Candidate index changed: regenerate its optional transport before validating dispatch"
    transport = pins[sha(original)]
    assert gzip.decompress((site / transport["path"]).read_bytes()) == original
    combined = {}
    for bucket, ref in transport["shards"].items():
        wire = (site / ref["path"]).read_bytes()
        raw = gzip.decompress(wire)
        assert len(wire) == ref["wire_bytes"] and sha(wire) == ref["wire_sha256"]
        assert len(raw) == ref["decoded_bytes"] and sha(raw) == ref["sha256"]
        entries = json.loads(raw)["entries"]
        assert all(build_module.bucket(key) == bucket for key in entries)
        assert not combined.keys() & entries.keys()
        combined.update(entries)
    assert combined == json.loads(original)["entries"]


@pytest.mark.parametrize("kind", ["graph", "pdf", "http-decoded-graph", "non-gzip-graph", "invalid-pdf-mime", "invalid-pdf-header"])
@pytest.mark.parametrize("owner", ["HL-IARPA", "jimhcyang"])
def test_approved_external_transports_keep_original_checks(page, fixture_site, kind, owner):
    pdf = "pdf" in kind
    raw = b"%PDF-1.7\noriginal\n" if pdf else encoded({"raw": "original graph source"})
    if kind == "invalid-pdf-header":
        raw = b"not an original PDF"
    wire = raw if pdf or kind == "non-gzip-graph" else gzip.compress(raw, mtime=0)
    url = "https://raw.githubusercontent.com/HL-IARPA/matryoshka-demo/" + "a" * 40 + "/datasets/" + (
        "cib/source-pdfs/" + sha(wire) + ".pdf" if pdf else "iran/" + sha(wire) + ".json.gz")
    key = "/api/cib-pdf?doc_id=external&release=earlier" if pdf else "/graph-assets-v4/iran/external.json.gz"
    entries = {**fixture_site["entries"], key: dict(external_url=url.replace("/HL-IARPA/", f"/{owner}/"), sha256=sha(raw), wire_sha256=sha(wire),
        encoding="identity" if pdf else "gzip", mime="application/pdf" if pdf else "application/json")}
    index_raw = encoded(dict(version="matryoshka-public-api-index/1", entries=entries))
    site = fixture_site["site"]
    (site / "data/api-index.json").write_bytes(index_raw)
    build_module.build(site)
    html = (site / "index.html").read_text().replace(sha(fixture_site["index_raw"]), sha(index_raw))
    (site / "index.html").write_text(html)
    headers = {"Access-Control-Allow-Origin": "*"}
    if kind == "http-decoded-graph":
        headers["Content-Encoding"] = "gzip"
    mime = "text/plain" if kind == "invalid-pdf-mime" else "application/pdf" if pdf else "application/octet-stream"
    delivered = raw if kind == "http-decoded-graph" else wire
    page.context.route(url, lambda route: route.fulfill(status=200, body=delivered, content_type=mime, headers=headers))
    page.reload()
    result = page.evaluate("""async key=>{
      try{const v=await PublicReplay.verified(key);return {decoded:Array.from(v.decoded)};}
      catch(e){return {code:e.code};}
    }""", key)
    if kind in ("graph", "pdf"):
        assert bytes(result["decoded"]) == raw
    elif kind in ("http-decoded-graph", "non-gzip-graph"):
        assert result["code"] in ("INTEGRITY_FAILURE", "INVALID_GZIP")
    else:
        assert result["code"] == "INVALID_EXTERNAL_PDF"


def test_retained_dataset_wire_and_gzip_footer_sizes_fit_transport_bounds():
    manifest = json.loads((ROOT / "datasets/manifest.json").read_bytes())
    for name in {row["path"] for row in manifest["files"]}:
        path = ROOT / name
        assert path.stat().st_size <= 64 * 1024 ** 2, name
        if name.endswith(".gz"):
            with path.open("rb") as stream:
                stream.seek(-4, 2)
                decoded = struct.unpack("<I", stream.read())[0]
            assert decoded <= 512 * 1024 ** 2, name


def test_legacy_empty_identity_packets_are_still_supported(page):
    assert page.evaluate("async()=>{const v=await PublicReplay.verified('/api/source-v6?case_id=empty&source_id=empty');return v.decoded.length;}") == 0


@pytest.mark.parametrize("version,digest,size", [
    (1, "92133b433d32c25aac2d4da7fc88449082d3ffed4c322f55b2b1e42c789338de", 19361),
    (2, "85429b104ca1a9cff8728073c53eb987613c750cc4b5007385ff73d03c801b1c", 5338),
])
def test_only_reviewed_postrun_sidecars_are_allowed(page, fixture_site, version, digest, size):
    path = f"data/postrun-references-v{version}/{digest}.json"
    raw = (ROOT / "site" / path).read_bytes()
    assert len(raw) == size and sha(raw) == digest
    target = fixture_site["site"] / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    ref = dict(path=path, sha256=digest, bytes=size)
    value = page.evaluate("""async ref=>{
      const bytes=await PublicReplay.staticBytes(ref);
      return {bytes:bytes.length,sha256:[...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(x=>x.toString(16).padStart(2,'0')).join('')};
    }""", ref)
    assert value == dict(bytes=size, sha256=digest)
    for invalid in (dict(ref, bytes=size+1), dict(ref, sha256="0"*64),
                    dict(ref, path=path.replace(digest, "0"*64), sha256="0"*64),
                    dict(ref, path=path.replace(f"-v{version}/", "-v3/")),
                    dict(ref, path="data/qa/"+digest+".json")):
        assert page.evaluate("""async ref=>{
          try{await PublicReplay.staticBytes(ref);return null;}catch(e){return e.code;}
        }""", invalid) == "INVALID_STATIC_REFERENCE"


def test_entry_lookup_uses_only_exact_shards_and_defensive_copies(page, fixture_site):
    value = page.evaluate("""async()=>{
      const first=await PublicReplay.entry('/api/cib-pdf?document_id=test');
      first.path='data/private.json';first.transport_extension.notes.push('mutated');
      const second=await PublicReplay.entry('/api/cib-pdf?release=earlier&doc_id=test');
      return {second,stats:PublicReplay.transportStats()};
    }""")
    assert value["second"] == fixture_site["entries"]["/api/cib-pdf?doc_id=test&release=earlier"]
    assert value["stats"]["fullIndexLoaded"] is False
    assert value["stats"]["indexShards"] == 1
    assert fixture_site["counts"][fixture_site["pdf_path"]] == 0
    assert fixture_site["counts"]["data/api-index.json"] == 0
    assert page.evaluate("async()=>await PublicReplay.entry('/api/cib-pdf?doc_id=not-exported')") is None
    assert page.evaluate("async()=>await PublicReplay.entry('/data/qa/not-exported.json')") is None
    assert page.evaluate("async()=>await PublicReplay.ready") == json.loads(fixture_site["index_raw"])


def test_entry_lookup_preserves_current_pins_and_request_guards(page, fixture_site):
    assert page.evaluate("async key=>await PublicReplay.entry(key)", fixture_site["current_key"]) == fixture_site["entries"][fixture_site["current_key"]]
    for request, expected in (("/api/cib-pdf?doc_id=test&doc_id=other", "DUPLICATE_PARAMETER"),
                              ("/api/current/cib-pdf?case_id=test", "MISSING_PARAMETER"),
                              ("/api/private-model", "API_NOT_ALLOWLISTED"),
                              ("https://provider.invalid/api/health", "NONLOCAL_REQUEST")):
        assert page.evaluate("async key=>{try{await PublicReplay.entry(key);return null;}catch(e){return e.code;}}", request) == expected


def test_entry_lookup_independent_abort_and_legacy_fallback(page, fixture_site):
    for path in (fixture_site["site"] / "runtime/transport").glob("*.gz"):
        fixture_site["state"]["delay"][str(path.relative_to(fixture_site["site"]))] = 0.2
    result = page.evaluate("""async()=>{
      const c=new AbortController(),start=performance.now();
      const a=PublicReplay.entry('/api/cib-pdf?doc_id=test',c.signal).catch(e=>[e.name,performance.now()-start]);
      const b=PublicReplay.entry('/api/cib-pdf?doc_id=test');setTimeout(()=>c.abort(),20);
      return [await a,await b];
    }""")
    assert result[0][0] == "AbortError" and result[0][1] < 190
    assert result[1] == fixture_site["entries"]["/api/cib-pdf?doc_id=test&release=earlier"]
    assert sum(v for p, v in fixture_site["counts"].items() if p.startswith("runtime/transport/")) == 1
    page.goto(fixture_site["base"] + "legacy.html")
    assert page.evaluate("async()=>await PublicReplay.entry('/api/native-v6?case_id=legacy')") == fixture_site["entries"]["/api/native-v6?case_id=legacy&config=llm_readings"]
    assert page.evaluate("PublicReplay.transportStats().fullIndexLoaded") is True


def test_entry_lookup_does_not_allow_prototype_or_encoding_mutation(page, fixture_site):
    value = page.evaluate("""async()=>{
      const index=await PublicReplay.ready;
      const original=index.entries['/api/health'];let prototypeError;
      try{Object.setPrototypeOf(index.entries,{'/api/health':original});}catch(e){prototypeError=e.name;}
      try{delete index.entries['/api/health'];index.entries['/api/health']={...original,encoding:'unknown'};}catch(_){}
      return {record:await PublicReplay.entry('/api/health'),prototypeError};
    }""")
    assert value == dict(record=fixture_site["entries"]["/api/health"], prototypeError="TypeError")


def test_ready_cannot_replace_or_mutate_private_metadata_authority(page, fixture_site):
    result = page.evaluate("""async ref=>{
      const index=await PublicReplay.ready,before=await PublicReplay.entry('/api/health');
      const replacement={path:ref.path,sha256:ref.sha256,wire_sha256:ref.sha256,mime:'application/json',encoding:'identity'};
      let replacementError,nestedError;
      try{index.entries['/api/health']=replacement;}catch(e){replacementError=e.name;}
      const pdf=index.entries['/api/cib-pdf?doc_id=test&release=earlier'];
      try{pdf.transport_extension.notes.push('untrusted');}catch(e){nestedError=e.name;}
      const after=await PublicReplay.entry('/api/health'),packet=await PublicReplay.verified('/api/health');
      return {before,after,body:JSON.parse(new TextDecoder().decode(packet.decoded)),nestedError,
        frozen:[index,index.entries,index.entries['/api/health'],pdf,pdf.transport_extension,pdf.transport_extension.notes].map(Object.isFrozen)};
    }""", fixture_site["ref"])
    assert result["before"] == result["after"], "ready() metadata redirected the next exact route lookup"
    assert result["body"] == {"status": "saved"}
    assert all(result["frozen"]) and result["nestedError"] == "TypeError"


def test_verified_entry_cannot_redirect_private_lazy_shard(page, fixture_site):
    result = page.evaluate("""async ref=>{
      const first=await PublicReplay.verified('/api/health'),before=await PublicReplay.entry('/api/health');
      let mutationError;
      try{Object.assign(first.entry,{path:ref.path,sha256:ref.sha256,wire_sha256:ref.sha256,encoding:'identity'});}catch(e){mutationError=e.name;}
      const after=await PublicReplay.entry('/api/health'),packet=await PublicReplay.verified('/api/health');
      return {before,after,body:JSON.parse(new TextDecoder().decode(packet.decoded)),mutationError,
        frozen:Object.isFrozen(first.entry),full:PublicReplay.transportStats().fullIndexLoaded};
    }""", fixture_site["ref"])
    assert result["before"] == result["after"], "verified().entry changed trusted dispatch metadata"
    assert result["body"] == {"status": "saved"}
    assert result["frozen"] and result["mutationError"] == "TypeError" and result["full"] is False


def test_blocked_persistent_queue_has_separate_payload_byte_bound(page, fixture_site):
    refs = []
    for index in range(40):
        raw = encoded(dict(index=index, padding="x" * (1024 * 1024)))
        path = "data/fresh-saved-v1/publications/" + sha(raw) + ".json"
        target = fixture_site["site"] / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        refs.append(dict(path=path, sha256=sha(raw), bytes=len(raw)))
    value = page.evaluate("""async refs=>{
      Object.defineProperty(navigator,'locks',{value:{request:()=>new Promise(()=>{})}});
      const read=(async()=>{for(const ref of refs)await PublicReplay.staticBytes(ref);return true;})();
      const finished=await Promise.race([read,new Promise(r=>setTimeout(()=>r(false),10000))]);
      return {finished,stats:PublicReplay.transportStats(),limits:PublicReplay.transportLimits};
    }""", refs)
    assert value["finished"], "Optional persistence must not block verified reads"
    stats, limits = value["stats"], value["limits"]
    assert stats["cacheWritesPending"] < len(refs), "Blocked Web Lock retained every 1 MiB body without admission control"
    assert stats["cacheWritesPending"] <= limits["pendingWrites"]
    assert stats["cacheWriteBytesPending"] <= limits["pendingWriteBytes"]
    assert stats["memoryBytes"] <= limits["memoryBytes"]
    assert stats["cacheWritesSkipped"] > 0


def test_blocked_persistent_queue_has_item_admission_bound(page, fixture_site):
    refs = []
    for index in range(80):
        raw = encoded(dict(index=index))
        path = "data/fresh-saved-v1/publications/" + sha(raw) + ".json"
        target = fixture_site["site"] / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        refs.append(dict(path=path, sha256=sha(raw), bytes=len(raw)))
    value = page.evaluate("""async refs=>{
      Object.defineProperty(navigator,'locks',{value:{request:()=>new Promise(()=>{})}});
      for(const ref of refs)await PublicReplay.staticBytes(ref);
      return {stats:PublicReplay.transportStats(),limits:PublicReplay.transportLimits};
    }""", refs)
    assert value["stats"]["cacheWritesPending"] == value["limits"]["pendingWrites"]
    assert value["stats"]["cacheWritesSkipped"] == len(refs) - value["limits"]["pendingWrites"]
    assert value["stats"]["cacheWriteBytesPending"] <= value["limits"]["pendingWriteBytes"]


@pytest.mark.parametrize("reject", [False, True])
def test_persistent_queue_releases_accounting_after_storage_finishes(page, fixture_site, reject):
    value = page.evaluate("""async ({ref,reject})=>{
      let release;const gate=new Promise(r=>release=r);
      Object.defineProperty(navigator,'locks',{value:{request:async(_name,callback)=>{await gate;if(reject)throw Error('storage failed');return callback();}}});
      await PublicReplay.staticBytes(ref);
      const blocked=PublicReplay.transportStats();release();
      for(let i=0;i<200&&PublicReplay.transportStats().cacheWritesPending;i++)await new Promise(r=>setTimeout(r,10));
      return {blocked,drained:PublicReplay.transportStats()};
    }""", dict(ref=fixture_site["ref"], reject=reject))
    assert value["blocked"]["cacheWritesPending"] == 1
    assert value["blocked"]["cacheWriteBytesPending"] == fixture_site["ref"]["bytes"]
    assert value["drained"]["cacheWritesPending"] == value["drained"]["cacheWriteBytesPending"] == 0
    assert value["drained"]["cacheWriteFailures"] == int(reject)
