"""
Grader H03 (NAT & OSPF) - Jaringan Komputer 2026.

Menilai butir "Grader" (47 poin) pada Marking Guide H03 dari berkas H03_[NPM].pkt
memakai ptdecoder yang disertakan di vendor/ptdecoder (lihat patches/ptdecoder_h03.patch).

Pemakaian:
    python grade_h03.py H03_2306123123.pkt                  # satu berkas, NPM dari nama berkas
    python grade_h03.py H03_Sample.pkt --npm 1234567890      # NPM ditentukan manual
    python grade_h03.py H03_2306123123.pkt --json            # keluaran JSON
    python grade_h03.py --batch submissions/ --out hasil.csv # semua .pkt dalam folder -> CSV
"""
from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "vendor"))
import ptdecoder  # noqa: E402  (ptdecoder versi vendor/)

# ----------------------------------------------------------------------------- nilai unik
@dataclass
class Expected:
    npm: str
    x: int
    npm3: int
    pid: int
    farmasi_total: int
    klinik_total: int
    farmasi: ipaddress.IPv4Network
    klinik: ipaddress.IPv4Network
    link: ipaddress.IPv4Network
    publik: ipaddress.IPv4Network
    pool_start: ipaddress.IPv4Address
    pool_end_min: ipaddress.IPv4Address
    pool_end_max: ipaddress.IPv4Address

    @classmethod
    def from_npm(cls, npm: str) -> "Expected":
        x, npm3 = int(npm[-2:]), int(npm[-3:])
        f_tot = 350 + 200 + 80 + (npm3 % 50) + 2
        k_tot = 150 + 100 + 40 + (npm3 % 30) + 2
        start = ipaddress.IPv4Address(f"202.{x}.32.3")
        return cls(
            npm=npm, x=x, npm3=npm3, pid=npm3 + 1,
            farmasi_total=f_tot, klinik_total=k_tot,
            farmasi=ipaddress.IPv4Network(f"10.{x}.0.0/22"),
            klinik=ipaddress.IPv4Network(f"10.{x}.4.0/23"),
            link=ipaddress.IPv4Network(f"10.{x}.6.0/30"),
            publik=ipaddress.IPv4Network(f"202.{x}.32.0/20"),
            pool_start=start,
            pool_end_min=start + (f_tot + k_tot - 1),
            pool_end_max=ipaddress.IPv4Address(f"202.{x}.47.254"),
        )

    def marking_table(self) -> dict:
        return {
            "NPM": self.npm, "X": self.x, "NPM3": self.npm3, "Process-id MedPrima": self.pid,
            "Total Farmasi": self.farmasi_total, "Total Klinik": self.klinik_total,
            "Subnet Farmasi": str(self.farmasi), "Subnet Klinik": str(self.klinik),
            "Awal pool": str(self.pool_start), "Akhir pool minimal": str(self.pool_end_min),
            "Akhir pool maksimal": str(self.pool_end_max),
        }


# ----------------------------------------------------------------------------- hasil
@dataclass
class Item:
    id: str
    desc: str
    max: float
    got: float = 0.0
    note: str = ""


@dataclass
class Report:
    items: list[Item] = field(default_factory=list)
    flags: dict[str, str] = field(default_factory=dict)

    def add(self, id_, desc, max_, got, note=""):
        self.items.append(Item(id_, desc, max_, round(got, 2), note))

    @property
    def total(self):
        return round(sum(i.got for i in self.items), 2)

    @property
    def max_total(self):
        return round(sum(i.max for i in self.items), 2)


# ----------------------------------------------------------------------------- utilitas
def dev(doc, name):
    name = name.lower()
    return next((d for d in doc.devices if d.name.strip().lower() == name), None)


def cli_if(device, name):
    if not device or not device.router_config:
        return None
    return device.router_config.get_cli_interface(name)


def covers(net_addr: str, wildcard: str, ip: str) -> bool:
    """True jika IP cocok dengan pasangan network/wildcard (bit wildcard 1 = bebas)."""
    try:
        n = int(ipaddress.IPv4Address(net_addr)); w = int(ipaddress.IPv4Address(wildcard))
        i = int(ipaddress.IPv4Address(ip))
    except ValueError:
        return False
    return (n & ~w & 0xFFFFFFFF) == (i & ~w & 0xFFFFFFFF)


def wildcard_prefix(wildcard: str) -> int:
    """Panjang prefix ekuivalen dari wildcard (0.0.3.255 -> 22). Wildcard tidak kontigu -> 0."""
    w = int(ipaddress.IPv4Address(wildcard))
    inv = ~w & 0xFFFFFFFF
    bits = bin(inv).count("1")
    return bits if inv == ((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF) else 0


def ospf_score(device, pid, ip, full):
    """Poin untuk satu interface: penuh jika tercakup network area 0 di proses pid; setengah jika
    wildcard lebih luas dari /16; 0 jika tidak tercakup atau area bukan 0."""
    if not device or not device.router_config or not ip:
        return 0.0, "interface tanpa IP"
    best, note = 0.0, "tidak tercakup network area 0"
    for o in device.router_config.ospf_configs:
        if pid is not None and o.process_id != str(pid):
            continue
        for nw in o.networks:
            if not covers(nw.network, nw.wildcard_mask, ip):
                continue
            if nw.area not in ("0", "0.0.0.0"):
                note = f"tercakup tetapi area {nw.area}"
                continue
            got = full if wildcard_prefix(nw.wildcard_mask) >= 16 else full / 2
            if got > best:
                best, note = got, ("" if got == full else f"wildcard terlalu luas ({nw.network} {nw.wildcard_mask})")
    return best, note


# ----------------------------------------------------------------------------- penilaian
MED = ["PC1-Farmasi", "PC2-Farmasi", "Laptop-Farmasi", "PC1-Klinik", "PC2-Klinik", "Laptop-Klinik"]
TYPE_OF = {"PC": "pc", "Laptop": "laptop"}


def grade(doc, e: Expected) -> Report:
    r = Report()
    main, klinik, publik, nusa = (dev(doc, n) for n in
                                  ("Router-MedPrima-Main", "Router-MedPrima-Klinik", "Router-Publik", "Router-Main"))

    # --- Topologi
    got, miss = 0.0, []
    for n, d in (("Router-MedPrima-Main", main), ("Router-MedPrima-Klinik", klinik)):
        if d and (d.type or "").lower() == "router" and (d.model or "").upper() == "ISR4321": got += 0.5
        else: miss.append(n)
    r.add("T1", "Router MedPrima ada, tipe Router, model ISR4321", 1, got, ", ".join(miss))
    got, miss = 0.0, []
    for n, d in (("Router-MedPrima-Main", main), ("Router-MedPrima-Klinik", klinik)):
        if cli_if(d, "Serial0/1/0") and cli_if(d, "Serial0/1/1"): got += 0.5
        else: miss.append(n)
    r.add("T2", "NIM-2T terpasang (Serial0/1/0 dan Serial0/1/1)", 1, got, ", ".join(miss))
    got, miss = 0.0, []
    for n in ("Switch-Farmasi", "Switch-Klinik"):
        d = dev(doc, n)
        if d and (d.type or "").lower() == "switch" and (d.model or "").startswith("2960"): got += 0.5
        else: miss.append(n)
    r.add("T3", "Switch-Farmasi dan Switch-Klinik, model 2960", 1, got, ", ".join(miss))
    ok = [n for n in MED if (d := dev(doc, n)) and (d.type or "").lower() == TYPE_OF[n.split("-")[0].rstrip("12")].lower()]
    r.add("T4", "Enam end device Farmasi/Klinik ada dengan tipe sesuai", 2, 2 * len(ok) / 6,
          ", ".join(sorted(set(MED) - set(ok))))
    serial_ok = 0
    for a, pa, b, pb in (("Router-MedPrima-Main", "Serial0/1/1", "Router-MedPrima-Klinik", "Serial0/1/1"),
                         ("Router-MedPrima-Main", "Serial0/1/0", "Router-Publik", "Serial0/1/0")):
        for c in doc.connections:
            names = {c.from_device.name.lower(), c.to_device.name.lower()}
            if names == {a.lower(), b.lower()} and (c.cable_type or "").lower() == "eserial":
                serial_ok += 0.5
                break
    r.add("T6", "Main–Klinik dan Main–Publik terhubung kabel Serial", 1, serial_ok)

    # --- Alokasi IP
    table = [
        (klinik, "Router-MedPrima-Klinik", "Serial0/1/1", e.link[1], e.link.netmask),
        (klinik, "Router-MedPrima-Klinik", "GigabitEthernet0/0/0", e.klinik[1], e.klinik.netmask),
        (main, "Router-MedPrima-Main", "Serial0/1/1", e.link[2], e.link.netmask),
        (main, "Router-MedPrima-Main", "GigabitEthernet0/0/0", e.farmasi[1], e.farmasi.netmask),
        (main, "Router-MedPrima-Main", "Serial0/1/0", e.publik[1], e.publik.netmask),
        (publik, "Router-Publik", "Serial0/1/0", e.publik[2], e.publik.netmask),
    ]
    got, miss = 0.0, []
    for d, dn, ifn, ip, mask in table:
        ci = cli_if(d, ifn)
        if ci and ci.ip == str(ip) and ci.subnet_mask == str(mask): got += 0.25
        else: miss.append(f"{dn} {ifn}")
    r.add("A2", "IP interface router sesuai tabel", 1.5, got, ", ".join(miss))
    pools = [p for d in (main, klinik) if d and d.router_config for p in d.router_config.dhcp_pools]
    for id_, name, net in (("A3", "farmasi", e.farmasi), ("A4", "klinik", e.klinik)):
        p = next((p for p in pools if p.name.lower() == name), None)
        ok = bool(p and p.network == str(net.network_address) and p.mask == str(net.netmask)
                  and p.default_router == str(net[1]))
        r.add(id_, f"DHCP pool {name}", 0.75, 0.75 if ok else 0,
              "" if ok else ("pool tidak ada" if not p else f"{p.network} {p.mask} gw {p.default_router}"))
    # Packet Tracer tidak menyimpan IP hasil DHCP di .pkt, jadi yang dicek: DHCP aktif,
    # server DHCP terakhir = gateway divisinya, dan NIC tersambung ke switch divisinya.
    got, miss = 0.0, []
    for n in MED:
        d = dev(doc, n)
        div = "Farmasi" if "Farmasi" in n else "Klinik"
        gw = str((e.farmasi if div == "Farmasi" else e.klinik)[1])
        nic = next((i for i in (d.interfaces if d else []) if i.connected_device is not None), None)
        ok = bool(nic and nic.dhcp_enabled and nic.dhcp_server_ip == gw
                  and nic.connected_device.name.lower() == f"switch-{div.lower()}")
        if ok: got += 0.5
        else: miss.append(n)
    r.add("A5", "End device: DHCP aktif, server DHCP = gateway divisi, tersambung ke switch divisi", 3, got, ", ".join(miss))

    # --- OSPF
    def proc(d, pid):
        return bool(d and d.router_config and any(o.process_id == str(pid) for o in d.router_config.ospf_configs))
    r.add("O1", f"Klinik: router ospf {e.pid}", 2, 2 if proc(klinik, e.pid) else 0)
    for id_, d, ip in (("O2", klinik, e.klinik[1]), ("O3", klinik, e.link[1])):
        g, n = ospf_score(d, None, str(ip), 2)
        r.add(id_, f"Klinik: {ip} tercakup OSPF area 0", 2, g, n)
    r.add("O4", f"Main: router ospf {e.pid}", 2, 2 if proc(main, e.pid) else 0)
    for id_, ip in (("O5", e.farmasi[1]), ("O6", e.link[2]), ("O7", e.publik[1])):
        g, n = ospf_score(main, None, str(ip), 2)
        r.add(id_, f"Main: {ip} tercakup OSPF area 0", 2, g, n)
    g, n = ospf_score(publik, 1, str(e.publik[2]), 2)
    r.add("O8", "Publik: 202.X.32.0/20 di router ospf 1", 2, g, n)
    g1, _ = ospf_score(publik, 1, "203.0.116.2", 0.5)
    g2, _ = ospf_score(publik, 1, "142.250.0.1", 0.5)
    r.add("O9", "Publik: network Nusa Logistik masih ada di router ospf 1", 1, g1 + g2)

    # --- NAT
    rc = main.router_config if main and main.router_config else None
    pools = rc.nat_pools if rc else []
    pool = next((p for p in pools if p.name == e.npm), None)
    r.add("N1", "NAT pool bernama NPM", 3, 3 if pool else 0,
          "" if pool else "pool: " + ", ".join(p.name for p in pools))
    p = pool or (pools[0] if pools else None)
    try:
        s_ip = ipaddress.IPv4Address(p.start_ip) if p else None
        e_ip = ipaddress.IPv4Address(p.end_ip) if p else None
    except ValueError:
        s_ip = e_ip = None
    r.add("N2", "Awal pool 202.X.32.3", 2, 2 if s_ip == e.pool_start else 0, str(s_ip or ""))
    r.add("N3", "Akhir pool dalam rentang", 2, 2 if e_ip and e.pool_end_min <= e_ip <= e.pool_end_max else 0, str(e_ip or ""))
    r.add("N4", "Netmask pool 255.255.240.0", 1, 1 if p and p.netmask == "255.255.240.0" else 0)
    rule = next((x for x in (rc.nat_rules if rc else []) if x.nat_type in ("dynamic_pool", "dynamic_pat")), None)
    acl_lines = [a for a in (rc.acls if rc else []) if rule and a.name_or_number == rule.acl_name and a.action == "permit"]
    def acl_covers(net):
        return any(a.source_wildcard and covers(a.source, a.source_wildcard, str(net.network_address))
                   and covers(a.source, a.source_wildcard, str(net.broadcast_address)) for a in acl_lines)
    r.add("N5", "ACL mencakup subnet Farmasi", 1.5, 1.5 if acl_covers(e.farmasi) else 0)
    r.add("N6", "ACL mencakup subnet Klinik", 1.5, 1.5 if acl_covers(e.klinik) else 0)
    ok = bool(rule and rule.pool_name == e.npm and acl_lines)
    r.add("N7", "ip nat inside source list <ACL> pool <NPM>", 2, 2 if ok else 0,
          "" if ok else (f"list {rule.acl_name} pool {rule.pool_name}" if rule else "aturan tidak ada"))
    for id_, ifn, role, pts in (("N8", "GigabitEthernet0/0/0", "inside", 1.5),
                                ("N9", "Serial0/1/1", "inside", 1.5),
                                ("N10", "Serial0/1/0", "outside", 2)):
        ci = cli_if(main, ifn)
        r.add(id_, f"{ifn} ip nat {role}", pts, pts if ci and ci.nat_role == role else 0,
              "" if ci and ci.nat_role == role else f"tertulis: {ci.nat_role if ci else 'tidak ada'}")

    # --- Penanda tanpa poin
    note = next((n.text for n in doc.notes if e.npm in n.text), None)
    r.flags["F1 note berisi NPM"] = "ada" if note else "TIDAK ADA - cek syarat WAJIB Topologi"
    nrc = nusa.router_config if nusa and nusa.router_config else None
    intact = bool(nrc and nrc.nat_pools and any(x.nat_type.startswith("dynamic") for x in nrc.nat_rules)
                  and any(ci.nat_role == "outside" for ci in nrc.cli_interfaces))
    r.flags["F2 NAT Router-Main utuh"] = "ya" if intact else "TIDAK - cek jawaban O13 dan N14"
    wanted = [("PC2-Klinik", "Server-Google"), ("PC1-Farmasi", "PC1-Gudang"), ("PC2-Farmasi", "Server-Google"),
              ("PC1-Klinik", "PC1-Kurir"), ("PC1-Farmasi", "PC2-Klinik"), ("PC2-Klinik", "PC1-Farmasi"),
              ("PC1-Gudang", "PC1-Kurir"), ("PC1-Kurir", "PC1-Gudang"), ("PC1-Kurir", "PC1-Klinik")]
    saved = {(p.source_device.name.lower(), p.destination_device.name.lower())
             for s in doc.scenarios for p in s.pdus}
    r.flags["F3 PDU tersimpan"] = ", ".join(f"{a}→{b}" for a, b in wanted if (a.lower(), b.lower()) in saved) or "tidak ada"
    return r


def npm_from_name(path: str) -> str | None:
    m = re.search(r"H03_(\d{10})", Path(path).name, re.I)
    return m.group(1) if m else None


ITEM_IDS = ["T1", "T2", "T3", "T4", "T6", "A2", "A3", "A4", "A5",
            "O1", "O2", "O3", "O4", "O5", "O6", "O7", "O8", "O9",
            "N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8", "N9", "N10"]
TABLE_KEYS = ["X", "NPM3", "Process-id MedPrima", "Total Farmasi", "Total Klinik", "Akhir pool minimal"]
FLAG_KEYS = ["F1 note berisi NPM", "F2 NAT Router-Main utuh", "F3 PDU tersimpan"]


def grade_file(path: str, npm: str | None = None) -> dict:
    """Nilai satu berkas; tidak pernah melempar exception (berkas rusak -> status error)."""
    row: dict = {"file": Path(path).name, "npm": npm or npm_from_name(path) or ""}
    if not row["npm"]:
        row.update(status="error", error="NPM tidak ditemukan di nama berkas (pola H03_[NPM].pkt)")
        return row
    try:
        e = Expected.from_npm(row["npm"])
        rep = grade(ptdecoder.parse_pkt(path), e)
    except Exception as exc:  # berkas korup, bukan .pkt, dll.
        row.update(status="error", error=f"{type(exc).__name__}: {exc}")
        return row
    row.update(status="ok", score=rep.total, max=rep.max_total, error="")
    row.update({k: v for k, v in e.marking_table().items() if k in TABLE_KEYS})
    row.update({i.id: i.got for i in rep.items})
    row.update(rep.flags)
    row["catatan"] = "; ".join(f"{i.id}: {i.note}" for i in rep.items if i.note and i.got < i.max)
    row["_report"] = rep
    row["_expected"] = e
    return row


def run_batch(folder: str, out: str, delimiter: str) -> int:
    files = sorted(p for p in Path(folder).iterdir() if p.suffix.lower() == ".pkt")
    cols = ["file", "npm", "status", "score", "max"] + TABLE_KEYS + ITEM_IDS + FLAG_KEYS + ["catatan", "error"]
    n_err = 0
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=cols, delimiter=delimiter, extrasaction="ignore")
        w.writeheader()
        for p in files:
            row = grade_file(str(p))
            n_err += row["status"] != "ok"
            w.writerow(row)
            print(f"{row['status']:<5} {p.name:<28} {row.get('score', '-')}", file=sys.stderr)
    print(f"\n{len(files)} berkas, {n_err} error -> {out}", file=sys.stderr)
    return 1 if n_err else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pkt", nargs="?", help="berkas .pkt (mode satu berkas)")
    ap.add_argument("--npm", help="NPM, jika tidak dapat diambil dari nama berkas")
    ap.add_argument("--json", action="store_true", help="keluaran JSON (mode satu berkas)")
    ap.add_argument("--batch", metavar="FOLDER", help="nilai semua .pkt dalam folder")
    ap.add_argument("--out", default="hasil_grader_h03.csv", help="berkas CSV keluaran mode batch")
    ap.add_argument("--delimiter", default=",", help="pemisah CSV (pakai ';' untuk Excel berlokal Indonesia)")
    a = ap.parse_args(argv)

    if a.batch:
        sys.exit(run_batch(a.batch, a.out, a.delimiter))
    if not a.pkt:
        ap.error("berikan berkas .pkt atau --batch FOLDER")

    row = grade_file(a.pkt, a.npm)
    if row["status"] != "ok":
        print(f"ERROR {row['file']}: {row['error']}", file=sys.stderr)
        sys.exit(1)
    rep, e = row["_report"], row["_expected"]
    if a.json:
        print(json.dumps({"npm": row["npm"], "score": rep.total, "max": rep.max_total,
                          "marking_table": e.marking_table(), "items": [vars(i) for i in rep.items],
                          "flags": rep.flags}, ensure_ascii=False, indent=2))
        return
    print(f"H03 grader  NPM {row['npm']}  skor {rep.total:g}/{rep.max_total:g}\n")
    for i in rep.items:
        print(f"  {i.id:<4} {i.got:>5g}/{i.max:<4g} {i.desc}" + (f"   [{i.note}]" if i.note else ""))
    print("\nMarking Table:")
    for k, v in e.marking_table().items():
        print(f"  {k:<22} {v}")
    print("\nPenanda:")
    for k, v in rep.flags.items():
        print(f"  {k:<24} {v}")


if __name__ == "__main__":
    main()
