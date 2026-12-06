"""The ledger's Merkle tree and signed heads (RFC 9162 construction), and offline auditing."""
import base64
import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from hum import Target, merkle
from hum.ledger import CHAIN_START, _event_hash

ROOT = Path(__file__).resolve().parents[1]

# Certificate Transparency's reference inputs and the roots of their first n leaves.
CT_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
CT_ROOTS = ["6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"]


def test_roots_match_certificate_transparency_vectors():
    t = merkle.MemoryTree(merkle.leaf_hash(bytes.fromhex(x)) for x in CT_LEAVES)
    assert [merkle.root(t.get, n).hex() for n in range(1, 9)] == CT_ROOTS
    assert merkle.root(t.get, 0) == merkle.EMPTY_ROOT


def _reference_root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = merkle._split(len(leaves))
    return merkle.node_hash(_reference_root(leaves[:k]), _reference_root(leaves[k:]))


def test_every_inclusion_and_consistency_proof_up_to_40_leaves():
    leaves = [merkle.leaf_hash(os.urandom(8)) for _ in range(40)]
    t = merkle.MemoryTree(leaves)
    for n in range(1, 41):
        r = merkle.root(t.get, n)
        assert r == _reference_root(leaves[:n])
        for i in range(n):
            p = merkle.inclusion_proof(t.get, i, n)
            assert merkle.verify_inclusion(leaves[i], i, n, p, r)
            assert not merkle.verify_inclusion(leaves[(i + 1) % n], i, n, p, r) or n == 1
            if p:
                assert not merkle.verify_inclusion(leaves[i], i, n, p[:-1], r)
                assert not merkle.verify_inclusion(leaves[i], i, n, p + [p[0]], r)
        for m in range(0, n + 1):
            p = merkle.consistency_proof(t.get, m, n)
            old = merkle.root(t.get, m)
            assert merkle.verify_consistency(m, n, old, r, p)
            if 0 < m < n:
                assert not merkle.verify_consistency(m, n, old, r, p[:-1])
                assert not merkle.verify_consistency(m, n, merkle.node_hash(old, old), r, p)
                assert not merkle.verify_consistency(m, n, old, merkle.node_hash(r, r), p)
                assert not merkle.verify_consistency(n, m, r, old, p)


def test_a_rewritten_prefix_is_never_consistent():
    a = [merkle.leaf_hash(b"%d" % i) for i in range(20)]
    b = list(a)
    b[7] = merkle.leaf_hash(b"rewritten")
    ta, tb = merkle.MemoryTree(a), merkle.MemoryTree(b)
    for m in range(8, 20):
        p = merkle.consistency_proof(tb.get, m, 20)
        assert not merkle.verify_consistency(m, 20, merkle.root(ta.get, m), merkle.root(tb.get, 20), p)


# ------------------------------------------------------------------ the ledger
def busy_target(tmp_path, n=6):
    t = Target.init(tmp_path / "t")
    for i in range(n):
        t.issue_token(1, 1, f"label {i}", "127.0.0.1:7300")
    return t


def test_ledger_tree_matches_its_events_and_heads_verify(tmp_path):
    t = busy_target(tmp_path)
    head = t.sign_head()
    assert head["size"] == t.ledger.size() == 7
    assert t.verify_ledger()["ok"] and t.verify_ledger()["heads"] == 1
    from hum.ledger import event_leaf
    for seq in range(1, 8):
        e = t.ledger.event(seq)
        leaf = merkle.leaf_hash(event_leaf(e["seq"], e["ts"], e["device"], e["kind"], e["detail"]))
        assert merkle.verify_inclusion(leaf, seq - 1, 7, t.ledger.inclusion_proof(seq, 7), bytes.fromhex(head["root"]))


def test_old_ledgers_gain_a_tree_when_opened(tmp_path):
    t = busy_target(tmp_path)
    root = t.ledger.root()
    db = sqlite3.connect(str(tmp_path / "t" / "ledger.sqlite"))
    db.execute("DELETE FROM merkle")
    db.commit()
    db.close()
    t2 = Target.open(tmp_path / "t")
    assert t2.ledger.root() == root and t2.ledger.verify_merkle()


def test_editing_or_removing_events_is_detected(tmp_path):
    t = busy_target(tmp_path)
    t.sign_head()
    db = sqlite3.connect(str(tmp_path / "t" / "ledger.sqlite"))
    db.execute("UPDATE events SET detail='{}' WHERE seq=3")
    db.commit()
    r = Target.open(tmp_path / "t").verify_ledger()
    assert not r["ok"] and not r["chain_ok"] and not r["merkle_ok"] and r["bad_heads"] == [7]

    t = busy_target(tmp_path / "again")
    t.sign_head()
    db = sqlite3.connect(str(tmp_path / "again" / "t" / "ledger.sqlite"))
    db.execute("DELETE FROM events WHERE seq=7")             # dropping the newest event
    db.commit()
    r = Target.open(tmp_path / "again" / "t").verify_ledger()
    assert not r["ok"] and not r["merkle_ok"] and r["bad_heads"] == [7]


def rewrite_history(target_dir: Path, seq: int) -> None:
    """What an operator holding every key could do: change an event, then recompute the hash
    chain and the Merkle tree so the ledger is perfectly self-consistent again."""
    db = sqlite3.connect(str(target_dir / "ledger.sqlite"))
    db.execute("UPDATE events SET detail=? WHERE seq=?", ('{"rewritten":true}', seq))
    prev = CHAIN_START
    for s, ts, device, kind, body in db.execute("SELECT seq, ts, device, kind, detail FROM events ORDER BY seq").fetchall():
        h = _event_hash(prev, s, ts, device, kind, body)
        db.execute("UPDATE events SET prev=?, hash=? WHERE seq=?", (prev, h, s))
        prev = h
    db.execute("DELETE FROM merkle")
    db.execute("DELETE FROM heads")
    db.commit()
    db.close()


def test_a_rewritten_ledger_cannot_extend_a_head_an_auditor_kept(tmp_path):
    t = busy_target(tmp_path)
    kept = t.sign_head()                                     # an auditor stored this
    rewrite_history(tmp_path / "t", 4)
    t = Target.open(tmp_path / "t")
    assert t.verify_ledger()["ok"]                           # self-consistent: the ledger alone can't tell
    t.issue_token(1, 1, "later", "127.0.0.1:7300")
    new = t.sign_head()                                      # validly signed with the real key...
    assert merkle.verify_head(new["target_key_type"], bytes.fromhex(new["target_key"]), new["size"],
                              new["timestamp"], bytes.fromhex(new["root"]), base64.b64decode(new["signature"]))
    proof = t.ledger.consistency_proof(kept["size"], new["size"])
    assert not merkle.verify_consistency(kept["size"], new["size"], bytes.fromhex(kept["root"]),
                                         bytes.fromhex(new["root"]), proof)    # ...but exposed


# ------------------------------------------------------------------ the CLI
def test_cli_heads_proofs_and_audit(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(ROOT))

    def hum(*args, ok=True):
        r = subprocess.run([sys.executable, "-m", "hum"] + [str(x) for x in args], capture_output=True, text=True,
                           env=env, timeout=60)
        assert (r.returncode == 0) == ok, r.stdout + r.stderr
        return r.stdout

    t = tmp_path / "t"
    key = [ln.split()[-1] for ln in hum("target", "init", t).splitlines() if "identity key" in ln][0]
    hum("target", "token", t, "--address", "127.0.0.1:7300")
    (tmp_path / "h1.json").write_text(hum("target", "head", t))
    hum("target", "token", t, "--address", "127.0.0.1:7300")
    (tmp_path / "h2.json").write_text(hum("target", "head", t, "--since", tmp_path / "h1.json"))
    out = hum("audit", tmp_path / "h2.json", "--key", key, "--previous", tmp_path / "h1.json")
    assert "FAIL" not in out and "append-only" in out

    (tmp_path / "p.json").write_text(hum("target", "prove", t, 2))
    assert "is in the log" in hum("audit", tmp_path / "p.json", "--key", key)
    p = json.loads((tmp_path / "p.json").read_text())
    p["event"]["detail"] = p["event"]["detail"].replace("token", "t0ken")
    (tmp_path / "p-bad.json").write_text(json.dumps(p))
    assert "FAIL" in hum("audit", tmp_path / "p-bad.json", "--key", key, ok=False)

    other = Target.init(tmp_path / "other").anchor.public_bytes().hex()
    assert "FAIL" in hum("audit", tmp_path / "h2.json", "--key", other, ok=False)    # not this Target
    out = hum("audit", tmp_path / "p.json", "--key", key, "--previous", tmp_path / "h1.json", ok=False)
    assert "FAIL  no consistency proof from the previous head" in out

    shutil.copytree(t, tmp_path / "t-rewritten")
    rewrite_history(tmp_path / "t-rewritten", 2)
    hum("target", "head", tmp_path / "t-rewritten", "--since", tmp_path / "h2.json", ok=False)
    assert "intact" in hum("target", "log", t, "--verify")
