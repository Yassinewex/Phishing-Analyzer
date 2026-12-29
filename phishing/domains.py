"""Domain names: who owns them, and which ones imitate another."""
from __future__ import annotations

import ipaddress
import unicodedata
from functools import lru_cache
from pathlib import Path

import tldextract
import yaml

SETTINGS = yaml.safe_load((Path(__file__).parent / "settings.yml").read_text(encoding="utf-8"))
_split = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=False, cache_dir=None)

# Letters that look the same: Cyrillic and Greek, then digits
CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ո": "n", "ν": "v", "ο": "o", "α": "a", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "ı": "i", "ł": "l", "ø": "o",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
})


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def readable(host: str) -> str:
    """Domain in Unicode: xn--... becomes what the reader sees."""
    labels = []
    for label in host.lower().rstrip(".").split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


@lru_cache(maxsize=4096)
def registered(host: str) -> str:
    """Part of the name that someone bought: login.example.co.uk -> example.co.uk."""
    host = host.lower().rstrip(".")
    if not host or is_ip(host):
        return host
    parts = _split(host)
    if parts.suffix:
        return f"{parts.domain}.{parts.suffix}".strip(".")
    return ".".join(host.split(".")[-2:])       # reserved endings such as .example or .local


def belongs(host: str, domains) -> bool:
    """Is host one of these domains, or under one of them?"""
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def _plain(text: str) -> str:
    """Text as the eye reads it: accents removed, look-alike characters replaced."""
    text = unicodedata.normalize("NFKD", text.lower().translate(CONFUSABLE))
    text = "".join(c for c in text if not unicodedata.combining(c)).translate(CONFUSABLE)
    return text.replace("rn", "m").replace("vv", "w")


def _one_change(a: str, b: str) -> bool:
    """One letter added, removed, replaced, or two neighbours swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long = sorted((a, b), key=len)
    return any(long[:i] + long[i + 1:] == short for i in range(len(long)))


@lru_cache(maxsize=4096)
def imitates(host: str) -> tuple[str, str, int] | None:
    """(brand, why, points) if the name copies a known brand without belonging to it."""
    host = host.lower().rstrip(".")
    if not host or is_ip(host) or any(belongs(host, d) for d in SETTINGS["brands"].values()):
        return None
    shown, own = readable(host), registered(host)
    label, _, ending = readable(own).partition(".")
    for brand, domains in SETTINGS["brands"].items():
        name = brand.lower().replace(" ", "")
        targets = {name} | {d.split(".")[0] for d in domains if len(d.split(".")[0]) >= 5}
        # Large companies own their name in each country: amazon.de, paypal.fr, google.co.uk
        if label in targets and len(ending.split(".")[-1]) == 2 and ending not in SETTINGS["cheap_endings"]:
            return None
        common = brand in SETTINGS["common_words"]       # Apple, Outlook, Ledger: also ordinary words
        for target in targets:
            if len(target) >= 5 and label != target:
                if _plain(label) == _plain(target):
                    return brand, f"{shown} looks like {target}", 40
                if _one_change(label, target) and not common:       # one letter apart: a short name can be a real one (lindows, qmail)
                    return brand, f"{shown} is one letter away from {target}", 40 if len(target) >= 8 else 20
        # A short name such as UPS is found in too many ordinary words: whole words only
        words = [w for part in shown.split(".") for w in part.split("-")]
        plain = [_plain(w) for w in words]
        if name in words or _plain(name) in plain:
            return brand, f"{shown} uses the name {brand} but does not belong to it", 20 if common else 40
        if len(name) >= 6 and not common and any(_plain(name) in w for w in plain):
            return brand, f"{shown} contains the name {brand} but does not belong to it", 40
    return None
