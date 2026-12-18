"""Regression tests: standard library only, no operator package, network or source documents."""
import json
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

import audit
import benchmark as b
from check_sources import check_quote


class BenchmarkChecks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def test_paired_outcomes_and_redaction_subsets(self):
        cells = b.load()

        def counts(c):
            return c["n"], c["searchable"], c["excluded"]

        totals = b.total(cells)
        self.assertEqual(counts(totals), (456, 432, 53))
        self.assertEqual([totals[k] for k in b.PAIRS], [22, 2, 381, 51])
        self.assertEqual([counts(b.total(cells, tasks={t})) for t in b.TASKS],
                         [(92, 86, 9), (90, 83, 10), (84, 79, 4), (100, 94, 19), (90, 90, 11)])
        self.assertEqual(counts(b.total(cells, "cib", b.REDACTIONS)), (40, 39, 2))
        self.assertEqual(counts(b.total(cells, "fisc", b.REDACTIONS)), (37, 36, 26))
        self.assertEqual(counts(b.total(cells, "fisc")), (87, 81, 44))
        gaps = b.total(cells, tasks=b.REDACTIONS)
        self.assertEqual(counts(gaps), (190, 184, 30))
        self.assertEqual([gaps[k] for k in b.EXTRA], [186, 184, 177, 77, 28, 25])

    def test_untrusted_table(self):
        table = self.folder / "table.csv"
        text = b.TABLE.read_text()
        for changed in (text[:text.rfind("\n", 0, -1)], text + text.splitlines()[1],
                        text.replace("20,3,0,17,0", "20,3,0,18,0"),
                        text.replace("20,3,0,17,0", "20,3,0,16,1")):
            table.write_text(changed)
            with self.assertRaises(ValueError):
                b.load(table)

    def test_withhold_exactly_one(self):
        file = self.folder / "exclusion_audit_v048.csv"
        header = "source_table,requested_excluded_doc_ids,rows_before,rows_removed,rows_after\n"
        file.write_text(header + "task_feature_cache,D1,7,1,6\n")
        audit.check_exclusion(self.folder, "D1", "canb", "holdout")
        for source, arm in (("D2", "holdout"), ("D1", "baseline")):
            with self.assertRaises(ValueError):
                audit.check_exclusion(self.folder, source, "canb", arm)
        file.write_text(header + "task_feature_cache,D1,7,2,5\n")
        with self.assertRaises(ValueError):
            audit.check_exclusion(self.folder, "D1", "canb", "holdout")

    def test_corrupted_evidence(self):
        path = self.folder / "evidence.json"
        data = b'{"units":[]}'
        path.write_bytes(data)
        item = {"path": path.name, "size_bytes": len(data), "sha256": sha256(data).hexdigest()}
        (self.folder / "final_output_manifest_v0420.json").write_text(
            json.dumps({"file_count": 1, "files": [item]}))
        audit.verify_files(self.folder, [path.name])
        path.write_bytes(data[:-1] + b"!")
        with self.assertRaises(ValueError):
            audit.verify_files(self.folder, [path.name])

    def test_prediction_only(self):
        def same(prediction):
            return audit.same_words("R1=Two words@D1", prediction, "value_redaction", "D1")
        self.assertTrue(same("R1=TWO, words."))
        self.assertFalse(same("R1=words two"))
        self.assertFalse(same("R1=Two"))
        self.assertFalse(same(""))

    def test_quotation_scope_and_offsets(self):
        common = dict(document_id="D", date="1958-01-01", earlier_page=5)
        page = dict(common, text="abc", permitted=True, visibility="earlier",
                    source_sha256="page", raw_text_sha256=sha256(b"abc").hexdigest())
        quote = dict(common, canonical_page_id="p", start=1, end=3, text="bc", page_sha256="page")
        run = {"sources": {"p": page}, "condition": {"case": {"date": "1958-01-01"}}}
        check_quote(run, quote)
        with self.assertRaises(ValueError):
            check_quote(run, dict(quote, start=0))
        page["visibility"] = "later"
        with self.assertRaises(ValueError):
            check_quote(run, quote)


if __name__ == "__main__":
    unittest.main()
