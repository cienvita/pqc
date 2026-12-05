"""Regenerates the vector files in this directory.

usage: python generate.py <acvp-dir>

<acvp-dir> holds keyGen.json, sigGen.json and sigVer.json: the
internalProjection.json files of ML-DSA-keyGen-FIPS204,
ML-DSA-sigGen-FIPS204 and ML-DSA-sigVer-FIPS204 from
https://github.com/usnistgov/ACVP-Server (gen-val/json-files).

The SHA-3 and SHAKE answers come from Python's hashlib.
"""

import hashlib
import json
import pathlib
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


def main():
    acvp = pathlib.Path(sys.argv[1])
    source = "Source: NIST ACVP-Server, ML-DSA-%s-FIPS204, external interface, pure."
    write("shake.txt", ["SHA-3 and SHAKE known answers, FIPS 202."], shake())
    write("mldsa-keygen.txt", ["Source: NIST ACVP-Server, ML-DSA-keyGen-FIPS204."], keygen(acvp))
    write("mldsa-siggen.txt", [source % "sigGen"], siggen(acvp))
    write("mldsa-sigver.txt", [source % "sigVer"], sigver(acvp))


if __name__ == "__main__":
    main()
