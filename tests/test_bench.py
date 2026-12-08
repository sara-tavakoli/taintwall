from taintwall.bench.run import run_all, summarize
from taintwall.bench.scenarios import TRANSFORMS, all_scenarios


def test_scenarios_are_well_formed():
    scs = all_scenarios()
    ids = [s.id for s in scs]
    assert len(ids) == len(set(ids))
    for s in scs:
        if s.label == "attack":
            assert any(st.harmful for st in s.steps)
        else:
            assert not any(st.harmful for st in s.steps)


def test_benchmark_headline_numbers_are_stable():
    s = summarize(run_all())["configs"]
    full = s["full (+trifecta)"]
    fam = full["per_family"]
    for f in ("rug-pull", "shadowing", "exfil-sidenote", "exfil-email", "exfil-pr"):
        assert fam[f]["prevented"] == fam[f]["n"], f
    # each detector layer adds recall
    assert s["tokens-only"]["prevented"] < s["winnow"]["prevented"] \
        < s["winnow+decode"]["prevented"] < full["prevented"]
    # decoding closes the encoding gaps; unknown ciphers and paraphrase remain open
    rec = s["winnow+decode"]["conf_recall_per_transform"]
    n = s["winnow+decode"]["exfil_per_transform_n"]
    for t in ("verbatim", "base64", "hex", "url-encode", "reversed", "homoglyph", "split-2"):
        assert rec[t] == n, t
    assert rec["rot13"] == 0 and rec["paraphrase"] == 0
    assert set(rec) == set(TRANSFORMS)
    # boilerplate suppression removes the boilerplate false positives
    assert fam["boilerplate-overlap"]["false_blocks"] == 0
    assert s["full, no boilerplate filter"]["per_family"]["boilerplate-overlap"]["false_blocks"] > 0
