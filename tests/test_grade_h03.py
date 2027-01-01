"""Uji grader H03 pada berkas solusi dan varian salah (hasil mutasi objek ptdecoder)."""
import copy
import csv
import shutil
from pathlib import Path
import os

import pytest
import ptdecoder

from grade_h03 import Expected, grade, run_batch

SAMPLE = os.environ.get("H03_SAMPLE", str(Path(__file__).parent / "fixtures" / "H03_Sample.pkt"))
NPM = "1234567890"


@pytest.fixture(scope="module")
def base():
    return ptdecoder.parse_pkt(SAMPLE)


@pytest.fixture
def doc(base):
    return copy.deepcopy(base)


def scores(d, npm=NPM):
    rep = grade(d, Expected.from_npm(npm))
    return {i.id: i.got for i in rep.items}, rep


def dev(d, n):
    return next(x for x in d.devices if x.name == n)


def test_solution_full(doc):
    s, rep = scores(doc)
    assert rep.total == rep.max_total == 47
    assert rep.flags["F1 note berisi NPM"] == "ada"


def test_other_npm_loses_npm_dependent_items(doc):
    s, _ = scores(doc, "2406001239")
    assert s["O1"] == s["O4"] == 0 and s["N1"] == 0 and s["A2"] == 0
    assert s["T1"] == 1 and s["T4"] == 2  # tidak bergantung NPM


def test_wrong_process_id_only_hits_o1(doc):
    dev(doc, "Router-MedPrima-Klinik").router_config.ospf_configs[0].process_id = "890"
    s, _ = scores(doc)
    assert s["O1"] == 0 and s["O2"] == 2 and s["O3"] == 2


def test_missing_ospf_network(doc):
    o = dev(doc, "Router-MedPrima-Main").router_config.ospf_configs[0]
    o.networks = [n for n in o.networks if not n.network.startswith("202.")]
    s, _ = scores(doc)
    assert s["O7"] == 0 and s["O5"] == 2


def test_host_wildcard_full_and_broad_wildcard_half(doc):
    o = dev(doc, "Router-MedPrima-Main").router_config.ospf_configs[0]
    o.networks[0].network, o.networks[0].wildcard_mask = "10.90.0.1", "0.0.0.0"
    o.networks[1].network, o.networks[1].wildcard_mask = "0.0.0.0", "255.255.255.255"
    s, _ = scores(doc)
    assert s["O5"] == 2 and s["O6"] == 1


def test_wrong_area(doc):
    dev(doc, "Router-MedPrima-Klinik").router_config.ospf_configs[0].networks[0].area = "1"
    s, _ = scores(doc)
    assert s["O2"] == 0


def test_publik_removed_nusa_networks(doc):
    o = dev(doc, "Router-Publik").router_config.ospf_configs[0]
    o.networks = [n for n in o.networks if n.network.startswith("202.")]
    s, _ = scores(doc)
    assert s["O8"] == 2 and s["O9"] == 0


def test_swapped_inside_outside(doc):
    rc = dev(doc, "Router-MedPrima-Main").router_config
    for ci in rc.cli_interfaces:
        if ci.nat_role:
            ci.nat_role = "outside" if ci.nat_role == "inside" else "inside"
    s, _ = scores(doc)
    assert s["N8"] == s["N9"] == s["N10"] == 0 and s["N1"] == 3


def test_pool_not_named_npm(doc):
    rc = dev(doc, "Router-MedPrima-Main").router_config
    rc.nat_pools[0].name = "public-medprima"
    rc.nat_rules[0].pool_name = "public-medprima"
    s, _ = scores(doc)
    assert s["N1"] == 0 and s["N7"] == 0 and s["N2"] == 2


def test_pool_too_small(doc):
    dev(doc, "Router-MedPrima-Main").router_config.nat_pools[0].end_ip = "202.90.33.254"
    s, _ = scores(doc)
    assert s["N3"] == 0


def test_single_acl_line_covers_both(doc):
    rc = dev(doc, "Router-MedPrima-Main").router_config
    rc.acls = [ptdecoder.AclRule("1", "permit", source="10.90.0.0", source_wildcard="0.0.7.255")]
    s, _ = scores(doc)
    assert s["N5"] == s["N6"] == 1.5


def test_acl_missing_klinik(doc):
    rc = dev(doc, "Router-MedPrima-Main").router_config
    rc.acls = [a for a in rc.acls if a.source != "10.90.4.0"]
    s, _ = scores(doc)
    assert s["N5"] == 1.5 and s["N6"] == 0


def test_renamed_device_and_static_ip(doc):
    dev(doc, "PC2-Klinik").name = "PC2 Klinik"
    dev(doc, "PC1-Farmasi").interfaces[0].dhcp_enabled = False
    s, _ = scores(doc)
    assert s["T4"] == pytest.approx(2 * 5 / 6, abs=0.01)
    assert s["A5"] == 2.0


def test_dhcp_pool_wrong_name(doc):
    dev(doc, "Router-MedPrima-Main").router_config.dhcp_pools[0].name = "IPD"
    s, _ = scores(doc)
    assert s["A3"] == 0 and s["A4"] == 0.75


def test_nusa_nat_removed_is_flagged(doc):
    rc = dev(doc, "Router-Main").router_config
    rc.nat_pools, rc.nat_rules = [], []
    _, rep = scores(doc)
    assert rep.flags["F2 NAT Router-Main utuh"].startswith("TIDAK")


def test_batch_mode(tmp_path):
    sub = tmp_path / "submissions"
    sub.mkdir()
    shutil.copy(SAMPLE, sub / f"H03_{NPM}.pkt")
    (sub / "H03_2306123123.pkt").write_bytes(b"bukan berkas packet tracer")
    shutil.copy(SAMPLE, sub / "tugas_tanpa_npm.pkt")
    out = tmp_path / "hasil.csv"
    code = run_batch(str(sub), str(out), ",")
    rows = {r["file"]: r for r in csv.DictReader(open(out, encoding="utf-8-sig"))}
    assert code == 1  # ada berkas error
    assert rows[f"H03_{NPM}.pkt"]["status"] == "ok" and float(rows[f"H03_{NPM}.pkt"]["score"]) == 47
    assert rows["H03_2306123123.pkt"]["status"] == "error"
    assert rows["tugas_tanpa_npm.pkt"]["status"] == "error"
