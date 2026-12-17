from sade_code_worker.devtools.taint_score import compare, score


def test_partial_is_neither_a_negative_nor_a_complete_finding():
    rows = [{"expected": str(a), "reported": str(b), "status": s, "case": str(i)}
            for i, (a, b, s) in enumerate([(1, 1, "complete"), (0, 0, "complete"),
                                           (1, 1, "partial"), (0, 0, "partial")])]
    result = score(rows)
    assert result["completed"] == 2 and result["correct"] == 2
    assert result["positive_hits"] == 2 and result["negative_alerts"] == 0
    assert result["f1"] == 100 and result["coverage"] == 50
    changed = [dict(x) for x in rows]
    changed[0]["status"] = "partial"
    changed[1]["reported"] = "1"
    assert len(compare(rows, changed)) == 2
