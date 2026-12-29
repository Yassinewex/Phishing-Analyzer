"""Measure the program on real emails: how many phishing emails it finds, how many good emails it accuses.

Runs on GitHub Actions. The phishing emails are real: do not run this on your own computer.
Phishing: github.com/rf-peixoto/phishing_pot, one email out of ten for each part.
Good emails: SpamAssassin public corpus (2002) and public Apache mailing lists (2026).
"study" was used to improve the checks. "exam" was not.

python tests/benchmark.py FOLDER_OF_PHISHING study|exam
"""
from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import urllib.request
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from phishing.analysis import analyse  # noqa: E402

CORPUS = "https://spamassassin.apache.org/old/publiccorpus/20030228_"
LISTS = "https://lists.apache.org/api/mbox.lua?"
PARTS = {      # last digit of the number of the phishing email, archive of ordinary emails, half of the newsletters, mailing lists
    "study": ("0", "easy_ham_2", 0, "2026-10", ["dev@airflow.apache.org", "user@flink.apache.org", "announce@apache.org", "dev@kafka.apache.org"]),
    "exam": ("3", "easy_ham", 1, "2026-11", ["users@tomcat.apache.org", "user@spark.apache.org", "dev@beam.apache.org", "dev@lucene.apache.org",
                                             "dev@superset.apache.org", "users@camel.apache.org"]),
}
# The build fails below this: phishing found, ordinary emails accused, newsletters accused (percent)
LIMITS = {"phishing": 70, "ordinary": 2, "newsletters": 25}


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})     # noqa: S310
    with urllib.request.urlopen(request, timeout=120) as answer:                     # noqa: S310
        return answer.read()


def corpus(name: str) -> list[bytes]:
    with tarfile.open(fileobj=io.BytesIO(fetch(f"{CORPUS}{name}.tar.bz2")), mode="r:bz2") as archive:
        return [archive.extractfile(m).read() for m in archive if m.isfile() and not m.name.endswith("cmds")]


def mailing_list(address: str, month: str) -> list[bytes]:
    name, domain = address.split("@")
    data = fetch(f"{LISTS}list={name}&domain={domain}&d={month}")
    return [b"From " + x for x in re.split(rb"(?:\A|\n)From (?=\S+ .{10,40}\d{4})", data) if len(x) > 200]


def phishing(digit: str, folder: str) -> list[bytes]:
    # The collection replaces the real recipient by phishing@pot, which is not a possible address
    return [f.read_bytes().replace(b"phishing@pot", b"reader@pot.example") for f in sorted(Path(folder).glob(f"*{digit}.eml"))]


def one(raw: bytes) -> str:
    try:
        return analyse(raw).verdict
    except ValueError:
        return "unreadable"


def main() -> int:
    folder, part = sys.argv[1:3]
    digit, ordinary, half, month, lists = PARTS[part]
    sets = {
        "phishing": phishing(digit, folder),
        "ordinary, 2002": corpus(ordinary),
        "ordinary, 2026": [m for a in lists for m in mailing_list(a, month)],
        "newsletters": corpus("hard_ham")[half::2],
    }
    results, bad = [], False
    with ProcessPoolExecutor() as pool:
        for name, raw in sets.items():
            count = Counter(v for v in pool.map(one, raw, chunksize=20) if v != "unreadable")
            total = count.total()
            flagged = round(100 * (count["phishing"] + count["suspicious"]) / total, 1) if total else 0
            limit = LIMITS[name.split(",")[0]]
            bad |= total < 50 or (flagged < limit if name == "phishing" else flagged > limit)
            results.append({"part": part, "set": name, "emails": total, "flagged_percent": flagged, **{v: count[v] for v in ("phishing", "suspicious", "clear")}})
            print(results[-1], flush=True)
    Path(f"benchmark-{part}.json").write_text(json.dumps(results, indent=1) + "\n", encoding="utf-8")
    return int(bad)


if __name__ == "__main__":
    sys.exit(main())
