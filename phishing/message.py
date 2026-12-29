"""Take an email apart. Nothing is opened, run or downloaded."""
from __future__ import annotations

import base64
import hashlib
import io
import re
import zipfile
import zlib
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.utils import getaddresses
from html import unescape
from urllib.parse import parse_qs, unquote, urlsplit

from bs4 import BeautifulSoup

URL = re.compile(r"""\bhttps?://[^\s<>"'\]\)}|\\^`]+""", re.IGNORECASE)
MAX_UNPACKED = 20_000_000
DATA_FIELD = re.compile(r"""<(input|textarea)\b[^>]*(type\s*=\s*["']?(password|tel)|name\s*=\s*["']?[\w-]*(pass|pwd|card|cvv|phone|login|user|account|iban|pin\b))""",
                        re.IGNORECASE)


@dataclass
class Link:
    url: str
    text: str = ""            # what the reader sees
    where: str = "text"       # text, html, form, QR code, or the name of an attachment
    wrapped_by: str = ""      # filter that had rewritten the address

    @property
    def host(self) -> str:
        try:
            return (urlsplit(self.url).hostname or "").lower()
        except ValueError:
            return ""


@dataclass
class Attachment:
    name: str
    data: bytes
    declared: str
    kind: str = ""
    inside: list[str] = field(default_factory=list)
    locked: bool = False
    macros: list[str] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    password_form: bool = False
    script: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    @property
    def extension(self) -> str:
        return self.name.rsplit(".", 1)[-1].lower() if "." in self.name else ""


@dataclass
class Email:
    subject: str
    sender_name: str
    sender: str
    reply_to: str
    return_path: str
    to: list[str]
    date: str
    message_id: str
    text: str
    headers: list[tuple[str, str]]
    links: list[Link]
    attachments: list[Attachment]
    images: int = 0
    qr_codes: list[str] = field(default_factory=list)
    password_form: bool = False
    asks_data: bool = False       # a form with a field for an address, a phone number or a card
    raw: bytes = b""

    @property
    def sender_domain(self) -> str:
        return self.sender.rsplit("@", 1)[-1].lower() if "@" in self.sender else ""

    def header(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]


def unwrap(url: str) -> tuple[str, str]:
    """Real address behind the ones rewritten by mail filters and search engines."""
    for _ in range(3):
        try:
            parts = urlsplit(url)
            host, query = (parts.hostname or "").lower(), parse_qs(parts.query)
        except ValueError:
            return url, ""
        if host.endswith("safelinks.protection.outlook.com") and "url" in query:
            return unwrap(query["url"][0])[0], "Microsoft Safe Links"
        if host.endswith("urldefense.proofpoint.com") and "u" in query:
            return unwrap(unquote(query["u"][0].replace("-", "%").replace("_", "/")))[0], "Proofpoint"
        if host.endswith("urldefense.com") and "/v3/__" in url:
            return unwrap(url.split("/v3/__", 1)[1].split("__;", 1)[0])[0], "Proofpoint"
        if re.fullmatch(r"(www\.)?google\.[a-z.]+", host) and parts.path == "/url" and (query.get("q") or query.get("url")):
            url = (query.get("q") or query.get("url"))[0]
            return url, "Google redirect"
        break
    return url, ""


def _link(url: str, text: str = "", where: str = "text") -> Link:
    url = unescape(url.strip()).rstrip(".,;:!?")
    real, by = unwrap(url)
    return Link(real, " ".join(text.split())[:200], where, by)


def _from_html(html: str, where: str) -> tuple[str, list[Link], bool, bool, int]:
    """Text, links, password form?, script?, images."""
    soup = BeautifulSoup(html, "html.parser")
    links = [_link(a["href"], a.get_text(" ") or "", where) for a in soup.find_all(["a", "area"], href=True)
             if re.match(r"\s*(https?|javascript|data):", a["href"], re.IGNORECASE)]
    forms = soup.find_all("form")
    links += [_link(f["action"], "form", "form") for f in forms if re.match(r"\s*https?:", f.get("action") or "", re.IGNORECASE)]
    refresh = soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.IGNORECASE)})
    if refresh and (found := URL.search(refresh.get("content") or "")):
        links.append(_link(found[0], "automatic redirection", where))
    password = any((i.get("type") or "").lower() == "password" for i in soup.find_all("input"))
    script, images = bool(soup.find("script")), len(soup.find_all("img"))
    if where != "html":        # an attached page can hide addresses in its code
        links += [_link(u, "", where) for s in soup.find_all("script") for u in URL.findall(s.get_text())]
    for tag in soup(["script", "style", "head"]):
        tag.decompose()
    return soup.get_text(" ", strip=True), links, password, script, images


def kind(data: bytes) -> str:
    """Real type of a file, from its first bytes."""
    start = data[:8]
    if start.startswith(b"MZ"):
        return "program"
    if start.startswith(b"%PDF"):
        return "pdf"
    if start.startswith(b"PK\x03\x04"):
        try:
            names = zipfile.ZipFile(io.BytesIO(data)).namelist()
        except zipfile.BadZipFile:
            return "zip"
        return "office" if "[Content_Types].xml" in names else "zip"
    for magic, name in ((b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "old office"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"), (b"\x1f\x8b", "gzip"),
                        (b"\x89PNG", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"), (b"L\x00\x00\x00", "shortcut"), (b"{\\rtf", "rtf")):
        if start.startswith(magic):
            return name
    if data[32769:32774] == b"CD001":
        return "disk image"
    head = data[:2000].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html")) or b"<script" in head:
        return "html"
    return ""


def _pdf_links(data: bytes, name: str) -> list[Link]:
    """Addresses in a PDF, compressed parts included."""
    parts, total = [data], 0
    for m in re.finditer(rb"stream\r?\n(.*?)endstream", data, re.DOTALL):
        try:
            text = zlib.decompressobj().decompress(m[1], 2_000_000)
        except zlib.error:
            continue
        total += len(text)
        if total > MAX_UNPACKED:
            break
        parts.append(text)
    found = {u.decode("latin-1") for p in parts for u in re.findall(rb"/URI\s*\((https?://[^)]+)\)", p)}
    return [_link(u, "", name) for u in sorted(found)]


def _macros(data: bytes, name: str) -> list[str]:
    """Reasons to worry in the macros of an Office file. Empty: no macro."""
    from oletools.olevba import VBA_Parser
    try:
        parser = VBA_Parser(name, data=data)
    except Exception:          # noqa: BLE001 (oletools raises many kinds of errors on damaged files)
        return []
    try:
        if not parser.detect_vba_macros():
            return []
        reasons = {f"{word}: {why}" for type_, word, why in parser.analyze_macros() if type_ in ("AutoExec", "Suspicious")}
        return sorted(reasons)[:12] or ["The file contains a macro"]
    except Exception:          # noqa: BLE001
        return ["The file contains a macro that cannot be read"]
    finally:
        parser.close()


def _attachment(name: str, data: bytes, declared: str) -> Attachment:
    a = Attachment(name, data, declared, kind(data))
    if a.kind in ("zip", "office"):
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
            a.locked = any(i.flag_bits & 1 for i in archive.infolist())
            a.inside = [i.filename for i in archive.infolist() if not i.is_dir()][:200] if a.kind == "zip" else []
        except zipfile.BadZipFile:
            pass
    if a.kind in ("office", "old office"):
        a.macros = _macros(data, name)
    elif a.kind == "pdf":
        a.links = _pdf_links(data, name)
    elif a.kind == "html" or a.extension in ("html", "htm", "shtml", "xhtml", "svg"):
        _, a.links, a.password_form, a.script, _ = _from_html(data.decode("utf-8", "replace"), name)
        a.kind = a.kind or "html"
        if re.search(rb"atob\s*\(|unescape\s*\(|document\.write|fromCharCode", data):
            a.script = True
    return a


def _qr(data: bytes) -> list[str]:
    try:
        import zxingcpp
        from PIL import Image
        Image.MAX_IMAGE_PIXELS = 40_000_000
        return [r.text for r in zxingcpp.read_barcodes(Image.open(io.BytesIO(data)).convert("L")) if r.text]
    except Exception:          # noqa: BLE001 (an unreadable image is not an error for the analysis)
        return []


def _content(part) -> str:
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:
        return data.decode("latin-1")


def _address(value: str) -> tuple[str, str]:
    pairs = getaddresses([value]) if value else []
    return next(((n.strip(), a.strip().lower()) for n, a in pairs if "@" in a), (value.strip() if value else "", ""))


def parse(raw: bytes) -> Email:
    raw = re.sub(rb"\AFrom [^\r\n]*\r?\n", b"", raw.lstrip(b"\r\n\xef\xbb\xbf"))
    message = message_from_bytes(raw, policy=policy.compat32)
    from email.header import decode_header, make_header

    def text_of(value) -> str:
        try:
            return " ".join(str(make_header(decode_header(str(value)))).split())
        except (LookupError, UnicodeError, ValueError):
            return " ".join(str(value).split())

    headers = [(k, text_of(v)) for k, v in message.items()]
    first = {}
    for k, v in headers:
        first.setdefault(k.lower(), v)
    if not ("from" in first or "received" in first or "subject" in first):
        raise ValueError("This file is not an email. Save the email as .eml from your mail program and try again.")

    # The address is read before decoding, so that a trick in the name cannot change it
    raw_from = next((str(v) for k, v in message.items() if k.lower() == "from"), "")
    name, sender = _address(" ".join(raw_from.split()))
    name = text_of(name)
    texts, links, attachments, images, qr, password, asks = [], [], [], 0, [], False, False
    for part in message.walk():
        if part.is_multipart():
            continue
        kind_, filename = part.get_content_type(), part.get_filename()
        filename = text_of(filename).replace("/", "_").replace("\\", "_") if filename else ""
        data = part.get_payload(decode=True) or b""
        if kind_.startswith("image/"):
            images += 1
            if len(qr) < 10 and len(data) < 5_000_000:
                qr += _qr(data)
            if part.get_content_disposition() != "attachment":
                continue
        if filename or part.get_content_disposition() == "attachment":
            attachments.append(_attachment(filename or "unnamed", data, kind_))
        elif kind_ == "text/html":
            body, found, form, _, count = _from_html(_content(part), "html")
            texts.append(body)
            links += found
            password |= form
            asks |= bool(DATA_FIELD.search(_content(part)))
            images += count
            for b64 in re.findall(r"data:image/[a-z]+;base64,([A-Za-z0-9+/=\s]{100,})", _content(part))[:5]:
                try:
                    qr += _qr(base64.b64decode(b64))
                except ValueError:
                    pass
        elif kind_.startswith("text/"):
            body = _content(part)
            texts.insert(0, body)
            links += [_link(u) for u in URL.findall(body)]
    links += [_link(q, "", "QR code") for q in qr if URL.match(q)]
    links += [x for a in attachments for x in a.links]
    seen, unique = set(), []
    for x in sorted(links, key=lambda x: x.where == "text"):        # the version with a visible text is more useful
        if (x.url, x.text) not in seen and not (x.where == "text" and any(u == x.url for u, _ in seen)):
            seen.add((x.url, x.text))
            unique.append(x)
    return Email(
        subject=first.get("subject", ""), sender_name=name, sender=sender, reply_to=_address(first.get("reply-to", ""))[1],
        return_path=_address(first.get("return-path", ""))[1],
        to=[a.lower() for _, a in getaddresses([v for k, v in headers if k.lower() in ("to", "cc")]) if "@" in a],
        date=first.get("date", ""), message_id=first.get("message-id", ""), text="\n".join(t.strip() for t in texts if t.strip())[:100_000],
        headers=headers, links=unique[:300], attachments=attachments[:50], images=images, qr_codes=qr, password_form=password, asks_data=asks, raw=raw)
