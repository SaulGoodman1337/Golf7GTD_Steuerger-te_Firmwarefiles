#!/usr/bin/env python3
"""FRF/ODX-Entpacker fuer VAG-Flashdateien.

Schritt 1: FRF entschluesseln (rekursives XOR, Schluessel data/frf.key aus bri3d/VW_Flash).
Schritt 2: ODX lesen, Flash-Bloecke (FLASHDATA) als FD_<n>DATA.bin ausgeben.
           ENCRYPT-COMPRESS-METHOD: 1. Ziffer Kompression (0 = keine, A = LZSS),
           2. Ziffer Verschluesselung (0 = keine, sonst steuergeraetspezifisch).
           Bekannte Verfahren: DQ250-MQB-Getriebe (VW_Flash lib.crypto.dsg).
Schritt 3: Kennungen (EXPECTED-IDENTS, Sessions, Bloecke) als info.json ausgeben.

Aufruf: frf_extract.py <VW_Flash-Pfad> <Eingabedatei> <Ausgabeordner>
"""
import binascii, hashlib, io, json, sys, zipfile, pathlib
import xml.etree.ElementTree as ET

vwflash = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(vwflash))
from frf.decryptfrf import decrypt_data  # noqa: E402
from extractodx import decompress_raw_lzss10  # noqa: E402

KEY = (vwflash / "data" / "frf.key").read_bytes()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def dsg_crypto():
    from lib.crypto import dsg
    return dsg.DSG()


def unpack_container(raw):
    """Gibt (art, {name: bytes}) zurueck."""
    if raw[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(raw))
        return "zip-unverschluesselt", {i.filename: z.read(i) for i in z.infolist() if not i.is_dir()}
    dec = bytes(decrypt_data(KEY, raw))
    if dec[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(dec))
        return "frf-xor", {i.filename: z.read(i) for i in z.infolist() if not i.is_dir()}
    return "unbekannt", {}


def text(el, path):
    x = el.find(path)
    return x.text.strip() if x is not None and x.text else None


def parse_odx(odx, outdir, partno):
    info = {"bloecke": [], "idents": [], "sessions": []}
    root = ET.fromstring(odx)
    for s in root.findall(".//SESSIONS/SESSION"):
        sess = {"id": s.get("ID"), "short": text(s, "SHORT-NAME"), "idents": []}
        for ei in s.findall(".//EXPECTED-IDENTS/EXPECTED-IDENT"):
            sess["idents"].append({
                "name": text(ei, "SHORT-NAME"),
                "werte": [v.text.strip() for v in ei.findall(".//IDENT-VALUE") if v.text],
            })
        info["sessions"].append(sess)
    for ei in root.findall(".//ECU-MEM/MEM/SESSIONS/SESSION/EXPECTED-IDENTS/EXPECTED-IDENT"):
        pass
    for dg in root.findall(".//DATABLOCKS/DATABLOCK"):
        ref = dg.find("FLASHDATA-REF")
        seg = dg.find(".//SEGMENTS/SEGMENT")
        info["bloecke"].append({
            "datablock": text(dg, "SHORT-NAME"),
            "flashdata": ref.get("ID-REF") if ref is not None else None,
            "start": text(seg, "SOURCE-START-ADDRESS") if seg is not None else None,
            "groesse_unkomprimiert": text(seg, "UNCOMPRESSED-SIZE") if seg is not None else None,
        })
    sizes = {b["flashdata"]: b["groesse_unkomprimiert"] for b in info["bloecke"]}
    fd_out = []
    for fd in root.findall(".//FLASHDATAS/FLASHDATA"):
        name = text(fd, "SHORT-NAME") or fd.get("ID")
        method = text(fd, "ENCRYPT-COMPRESS-METHOD") or "00"
        data_el = fd.find("DATA")
        fmt = data_el.get("FORMAT") if data_el is not None else None
        content = data_el.text.strip() if data_el is not None and data_el.text else ""
        entry = {"name": name, "methode": method, "format": fmt}
        if len(content) <= 2:
            entry["status"] = "Loeschblock ohne Daten"
            fd_out.append(entry)
            continue
        try:
            raw = binascii.unhexlify(content)
        except binascii.Error:
            raw = content.encode()
        comp, enc = method[0].upper(), method[1].upper() if len(method) > 1 else "0"
        usize = sizes.get(fd.get("ID"))
        usize = int(usize, 0) if usize else None
        status = []
        data = raw
        if enc != "0":
            if partno.startswith("0D9300"):
                data = dsg_crypto().decrypt(raw)
                status.append("entschluesselt (DQ250-MQB, VW_Flash)")
            else:
                status.append("VERSCHLUESSELT (Methode %s, kein bekanntes Verfahren)" % method)
                (outdir / (name + "_roh_verschluesselt.bin")).write_bytes(raw)
                entry.update(status="; ".join(status), sha256_roh=sha(raw), bytes_roh=len(raw))
                fd_out.append(entry)
                continue
        if comp == "A" or (partno.startswith("0D9300") and enc != "0"):
            try:
                data = bytes(decompress_raw_lzss10(data, usize or len(data) * 8))
                status.append("LZSS entpackt")
            except Exception as e:  # noqa: BLE001
                status.append("LZSS fehlgeschlagen: %s" % e)
        elif comp != "0":
            status.append("Kompression %s unbekannt, roh ausgegeben" % comp)
        if not status:
            status.append("Klartext (weder verschluesselt noch komprimiert)")
        fn = name + ".bin"
        (outdir / fn).write_bytes(data)
        entry.update(status="; ".join(status), datei=fn, bytes=len(data), sha256=sha(data))
        fd_out.append(entry)
    info["flashdata"] = fd_out
    return info


def main():
    src = pathlib.Path(sys.argv[2])
    out = pathlib.Path(sys.argv[3])
    out.mkdir(parents=True, exist_ok=True)
    raw = src.read_bytes()
    partno = src.name[3:].split("_")[0]
    rep = {"quelle": src.name, "sha256_quelle": sha(raw), "teilenummer": partno}
    if raw.lstrip()[:5] == b"<?xml":
        art, files = "odx-klartext", {src.name: raw}
    else:
        art, files = unpack_container(raw)
    rep["container"] = art
    rep["inhalt"] = []
    for name, data in files.items():
        item = {"datei": name, "bytes": len(data), "sha256": sha(data)}
        (out / pathlib.Path(name).name).write_bytes(data)
        if name.lower().endswith((".odx", ".frf")) or data.lstrip()[:5] == b"<?xml":
            if data[:2] == b"PK" or not data.lstrip()[:5] == b"<?xml":
                # verschachteltes FRF/ZIP
                art2, files2 = unpack_container(data)
                item["verschachtelt"] = art2
                for n2, d2 in files2.items():
                    (out / pathlib.Path(n2).name).write_bytes(d2)
                    if d2.lstrip()[:5] == b"<?xml":
                        item.setdefault("odx", []).append(parse_odx(d2, out, partno))
            else:
                item["odx"] = parse_odx(data, out, partno)
        rep["inhalt"].append(item)
    (out / "info.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False))
    print(json.dumps({"quelle": src.name, "container": art,
                      "inhalt": [i["datei"] for i in rep["inhalt"]]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
