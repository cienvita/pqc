"""Regenerates the vector files in this directory.

usage: python generate.py <acvp-dir> <wycheproof-dir>

<acvp-dir> holds keyGen.json, sigGen.json and sigVer.json: the
internalProjection.json files of ML-DSA-keyGen-FIPS204,
ML-DSA-sigGen-FIPS204 and ML-DSA-sigVer-FIPS204 from
https://github.com/usnistgov/ACVP-Server (gen-val/json-files). It also
holds draft-celi-acvp-ml-dsa.html, the ACVP ML-DSA specification from
https://pages.nist.gov/ACVP, for its tables of rejection cases.

<wycheproof-dir> is testvectors_v1 of https://github.com/C2SP/wycheproof.

The SHA-3 and SHAKE answers come from Python's hashlib.
"""

import hashlib
import html
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).parent
KEYGEN_PER_SET = 5
SIGGEN_PER_GROUP = 3


def write(name, header, records):
    lines = ["# " + line for line in header]
    for record in records:
        lines.append("")
        lines.extend(f"{key} = {value}".rstrip() for key, value in record)
    (HERE / name).write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")


def groups(acvp, name):
    data = json.loads((acvp / (name + ".json")).read_text())
    for group in data["testGroups"]:
        if name == "keyGen" or (
            group["signatureInterface"] == "external" and group["preHash"] == "pure"
        ):
            yield group


def shake():
    algorithms = [
        ("SHAKE128", hashlib.shake_128, (16, 200)),
        ("SHAKE256", hashlib.shake_256, (16, 200)),
        ("SHA3-256", hashlib.sha3_256, (None,)),
        ("SHA3-512", hashlib.sha3_512, (None,)),
    ]
    lengths = [0, 1, 71, 72, 73, 135, 136, 137, 167, 168, 169, 500]
    for name, new, outputs in algorithms:
        for length in lengths:
            msg = bytes((7 * i + length) & 0xFF for i in range(length))
            for out in outputs:
                digest = new(msg).hexdigest() if out is None else new(msg).hexdigest(out)
                yield [("alg", name), ("msg", msg.hex().upper()), ("out", digest.upper())]


def keygen(acvp):
    for group in groups(acvp, "keyGen"):
        for test in group["tests"][:KEYGEN_PER_SET]:
            yield [
                ("set", group["parameterSet"]),
                ("tcId", test["tcId"]),
                ("seed", test["seed"]),
                ("pk", test["pk"]),
                ("sk", test["sk"]),
            ]


def siggen(acvp):
    for group in groups(acvp, "sigGen"):
        tests = sorted(group["tests"], key=lambda t: len(t["message"]))
        for test in tests[:SIGGEN_PER_GROUP]:
            yield [
                ("set", group["parameterSet"]),
                ("tcId", test["tcId"]),
                ("sk", test["sk"]),
                ("msg", test["message"]),
                ("ctx", test["context"]),
                ("rnd", test.get("rnd", "00" * 32)),
                ("sig", test["signature"]),
            ]


def sigver(acvp):
    for group in groups(acvp, "sigVer"):
        seen = set()
        for test in sorted(group["tests"], key=lambda t: len(t["message"])):
            if test["reason"] in seen:
                continue
            seen.add(test["reason"])
            yield [
                ("set", group["parameterSet"]),
                ("tcId", test["tcId"]),
                ("reason", test["reason"]),
                ("pk", test["pk"]),
                ("msg", test["message"]),
                ("ctx", test["context"]),
                ("sig", test["signature"]),
                ("result", "pass" if test["testPassed"] else "fail"),
            ]


def rejection(acvp):
    """Tables 1 and 2 of the ACVP specification: Sign_internal known answers that
    reject once for each reason, and ones that reject many times."""
    page = (acvp / "draft-celi-acvp-ml-dsa.html").read_text(encoding="utf-8")
    number = 0
    for caption in ("Known Answer Tests for Rejection Cases", "Known Answer Tests for Number of Rejection Cases"):
        table = page[page.rindex("<table", 0, page.index(caption)):]
        table = table[: table.index("</table>")]
        for row in re.findall(r"<tr.*?>(.*?)</tr>", table, re.S)[1:]:
            cells = [
                "".join(html.unescape(re.sub(r"<[^>]+>", "", cell)).split())
                for cell in re.findall(r"<td.*?>(.*?)</td>", row, re.S)
            ]
            number += 1
            record = [("set", cells[0]), ("tcId", number)]
            if len(cells) == 6:
                record.append(("rejections", cells.pop(1)))
            record += [("seed", cells[1]), ("keyHash", cells[2]), ("mprime", cells[3]), ("sigHash", cells[4])]
            yield record


WYCHEPROOF_SETS = ("44", "65", "87")


def wycheproof(directory, kind):
    for size in WYCHEPROOF_SETS:
        data = json.loads((directory / f"mldsa_{size}_{kind}_test.json").read_text(encoding="utf-8"))
        for group in data["testGroups"]:
            for test in group["tests"]:
                yield "ML-DSA-" + size, group, test


def wycheproof_verify(directory):
    for name, group, test in wycheproof(directory, "verify"):
        # A valid signature with nothing particular about it adds nothing to sigver.
        if test["result"] == "valid" and set(test["flags"]) <= {"ValidSignature", "ManySteps"}:
            continue
        yield [
            ("set", name),
            ("tcId", test["tcId"]),
            ("comment", test["comment"].replace("\u03c9", "omega")),
            ("flags", ",".join(test["flags"])),
            ("pk", group["publicKey"].upper()),
            ("msg", test["msg"].upper()),
            ("ctx", test.get("ctx", "").upper()),
            ("sig", test["sig"].upper()),
            ("result", "pass" if test["result"] == "valid" else "fail"),
        ]


def wycheproof_sign(directory, kind, key, field, invalid_only=False):
    """The signature is replaced by its SHA-256: signing is deterministic unless rnd is
    given, so the hash checks as much as the signature would."""
    for name, group, test in wycheproof(directory, kind):
        if invalid_only and test["result"] == "valid":
            continue
        signature = bytes.fromhex(test["sig"])
        record = [
            ("set", name),
            ("tcId", test["tcId"]),
            ("comment", test["comment"].replace("\u03c9", "omega")),
            ("flags", ",".join(test["flags"])),
            (field, group[key].upper()),
        ]
        # A test without msg signs mu directly (FIPS 204 algorithm 7, external mu).
        for optional in ("msg", "ctx", "mu", "rnd"):
            if optional in test:
                record.append((optional, test[optional].upper()))
        if test["result"] == "valid":
            record.append(("sigHash", hashlib.sha256(signature).hexdigest().upper()))
        record.append(("result", "pass" if test["result"] == "valid" else "fail"))
        yield record


def main():
    acvp = pathlib.Path(sys.argv[1])
    wycheproof_dir = pathlib.Path(sys.argv[2])
    source = "Source: NIST ACVP-Server, ML-DSA-%s-FIPS204, external interface, pure."
    write("shake.txt", ["SHA-3 and SHAKE known answers, FIPS 202."], shake())
    write("mldsa-keygen.txt", ["Source: NIST ACVP-Server, ML-DSA-keyGen-FIPS204."], keygen(acvp))
    write("mldsa-siggen.txt", [source % "sigGen"], siggen(acvp))
    write("mldsa-sigver.txt", [source % "sigVer"], sigver(acvp))
    write(
        "mldsa-rejection.txt",
        ["Source: NIST ACVP ML-DSA specification, tables 1 and 2, Sign_internal, deterministic."],
        rejection(acvp),
    )
    source = "Source: Wycheproof, testvectors_v1/mldsa_*_%s_test.json. Apache License 2.0."
    write("wycheproof-mldsa-verify.txt", [source % "verify"], wycheproof_verify(wycheproof_dir))
    write(
        "wycheproof-mldsa-sign-seed.txt",
        [source % "sign_seed"],
        wycheproof_sign(wycheproof_dir, "sign_seed", "privateSeed", "seed"),
    )
    write(
        "wycheproof-mldsa-sign-noseed.txt",
        [source % "sign_noseed"],
        # The valid cases repeat the ones in sign_seed with the key expanded.
        wycheproof_sign(wycheproof_dir, "sign_noseed", "privateKey", "sk", invalid_only=True),
    )


if __name__ == "__main__":
    main()
