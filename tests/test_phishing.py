"""Tests of the analysis. Every email here is invented."""
from __future__ import annotations

import base64
import csv
import io
import json
import re
import zipfile
import zlib
from email.message import EmailMessage
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection

from phishing import export
from phishing.__main__ import main
from phishing.analysis import analyse
from phishing.checks import defang
from phishing.dkim_check import SENDER, verify
from phishing.domains import imitates, registered
from phishing.message import _macros, kind, unwrap
from phishing.web import create_app, report

SAMPLES = Path(__file__).parent.parent / "samples"
GOOD = "mx.reader.example; spf=pass smtp.mailfrom=shop.example; dkim=pass header.d=shop.example; dmarc=pass header.from=shop.example"


def mail(text="Hello, see you on Monday.", html="", sender="Shop <news@shop.example>", auth=GOOD, files=(), **headers) -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, "sara@reader.example", headers.pop("subject", "Hello")
    if auth:
        m["Authentication-Results"] = auth
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for name, data in files:
        m.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


def codes(raw: bytes) -> set[str]:
    return {f.code for f in analyse(raw).findings}


def archive(*names: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n in names:
            z.writestr(n, "x")
    return out.getvalue()


# ---------------------------------------------------------------- examples

@pytest.mark.parametrize(("name", "verdict"), [
    ("bank_link", "phishing"), ("invoice_script", "phishing"), ("qr_code", "phishing"), ("html_attachment", "phishing"),
    ("boss_gift_cards", "phishing"), ("arabic_bank", "phishing"), ("newsletter", "clear"), ("colleague_pdf", "clear")])
def test_examples(name, verdict):
    assert analyse((SAMPLES / f"{name}.eml").read_bytes()).verdict == verdict


def test_every_example_is_listed():
    listed = {s["name"] for s in yaml.safe_load((SAMPLES / "index.yml").read_text(encoding="utf-8"))}
    assert listed == {f.stem for f in SAMPLES.glob("*.eml")}


def test_ordinary_email_is_clear():
    a = analyse(mail())
    assert (a.verdict, a.score, a.findings) == ("clear", 0, [])


# ---------------------------------------------------------------- sender

def test_sender_that_fails_dmarc():
    a = analyse(mail(auth="mx.reader.example; spf=fail; dkim=none; dmarc=fail"))
    assert [f.code for f in a.findings] == ["dmarc_fail"]
    assert a.verdict == "suspicious"


def test_only_the_first_result_is_trusted():
    raw = b"Authentication-Results: mx.reader.example; spf=fail; dkim=none; dmarc=fail\n" + mail()
    assert "dmarc_fail" in codes(raw)       # the sender can write the others himself


@pytest.mark.parametrize(("sender", "code"), [
    ('"service@paypal.com" <x@shop.example>', "name_is_address"), ("PayPal <x@shop.example>", "name_is_brand"),
    ("Bank <x@n0rthbank.example>", "sender_imitates"), ("Bank <x@localname>", "bad_sender"), ("Bank <x@pay.firebaseapp.com>", "free_sender"),
    ("Bank <x@pay.icu>", "cheap_sender"), ("Bank ✅ <x@shop.example>", "symbols"), ("nobody", "no_sender")])
def test_sender_tricks(sender, code):
    assert code in codes(mail(sender=sender))


def test_answer_to_a_free_mailbox():
    a = analyse(mail(Reply_To="boss@gmail.com"))
    assert [(f.code, f.points) for f in a.findings] == [("reply_elsewhere", 20)]
    assert not analyse(mail(Reply_To="help@mail.shop.example")).findings


# ---------------------------------------------------------------- domains

@pytest.mark.parametrize("host", ["paypa1.com", "paypal-secure.com", "paypal.com.login.example", "xn--pypal-4ve.com", "rnicrosoft.com", "micosoft.com"])
def test_imitations(host):
    assert imitates(host)


@pytest.mark.parametrize("host", ["paypal.com", "www.paypal.com", "groups.example", "pineapple.example", "shop.example", "10.0.0.1", ""])
def test_ordinary_names_are_not_imitations(host):
    assert imitates(host) is None


def test_registered_name():
    assert registered("login.shop.co.uk") == "shop.co.uk"
    assert registered("a.b.shop.example") == "shop.example"
    assert registered("192.0.2.1") == "192.0.2.1"


# ---------------------------------------------------------------- links

@pytest.mark.parametrize(("link", "code"), [
    ('<a href="https://evil.example/x">www.shop.example</a>', "link_lies"), ('<a href="http://192.0.2.7/x">open</a>', "ip_link"),
    ('<a href="https://shop.example@evil.example/">open</a>', "userinfo"), ('<a href="https://bit.ly/abc">open</a>', "short_link"),
    ('<a href="https://x.web.app/">open</a>', "free_page"), ('<a href="https://x.top/">open</a>', "cheap_link"),
    ('<a href="javascript:go()">open</a>', "code_link"), ('<a href="https://files.example/a.zip">open</a>', "download_link"),
    ('<form action="https://evil.example/"><input type="password"></form>', "password_form")])
def test_link_tricks(link, code):
    assert code in codes(mail(html=f"<p>Hello</p>{link}"))


def test_link_that_says_the_truth():
    assert not codes(mail(html='<a href="https://www.shop.example/news">shop.example</a> <a href="https://shop.example/">Read</a>'))


def test_address_that_contains_the_reader():
    assert "knows_you" in codes(mail(auth="", html='<a href="https://x.example/?e=sara@reader.example">open</a>'))


def test_rewritten_links_are_unwrapped():
    safe = "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa&data=1"
    assert unwrap(safe) == ("https://evil.example/a", "Microsoft Safe Links")
    assert unwrap("https://urldefense.com/v3/__https://evil.example/a__;!!x")[0] == "https://evil.example/a"
    assert unwrap("https://www.google.com/url?q=https://evil.example/a")[0] == "https://evil.example/a"
    assert unwrap("http://[bad")[0] == "http://[bad"


def test_defang():
    assert defang("https://a.evil.example/x.html") == "hxxps://a[.]evil[.]example/x.html"
    assert defang("a.evil.example") == "a[.]evil[.]example"


# ---------------------------------------------------------------- words

@pytest.mark.parametrize(("text", "code"), [
    ("Your account will be suspended", "pressure"), ("Votre compte est suspendu", "pressure"), ("Ihr Konto wurde gesperrt", "pressure"),
    ("Sua conta foi bloqueada", "pressure"), ("سيتم إيقاف الخدمة", "pressure"), ("Please verify your account", "secret"),
    ("Confirmez votre identité", "secret"), ("Bestätigen Sie Ihre Daten", "secret"), ("تأكيد حسابك", "secret"),
    ("Unpaid invoice", "money"), ("Facture impayée", "money"), ("You have won a gift card", "gift"), ("Vous avez gagné", "gift")])
def test_words_in_several_languages(text, code):
    assert codes(mail(text)) == {code}


# ---------------------------------------------------------------- attachments

@pytest.mark.parametrize(("name", "data", "code"), [
    ("invoice.js", b"x", "runs"), ("disk.iso", b"x", "container"), ("invoice.pdf.exe", b"MZ", "two_extensions"), ("invoice.pdf", b"MZ\x90", "disguised"),
    ("invoice\u202efdp.exe", b"MZ", "reversed_name"), ("page.html", b"<html><input type=password></html>", "html_file"),
    ("a.zip", archive("photo.jpg", "run.vbs"), "archive_runs")])
def test_attachment_tricks(name, data, code):
    assert code in codes(mail(files=[(name, data)]))


def test_ordinary_attachments():
    assert not codes(mail(files=[("notes.pdf", b"%PDF-1.4"), ("photos.zip", archive("a.jpg", "b.jpg"))]))


def test_link_in_a_compressed_pdf():
    pdf = b"%PDF-1.4\n1 0 obj<<>>stream\n" + zlib.compress(b"<< /URI (http://192.0.2.9/pay) >>") + b"\nendstream"
    a = analyse(mail(files=[("bill.pdf", pdf)]))
    assert [(x.url, x.where) for x in a.mail.links] == [("http://192.0.2.9/pay", "bill.pdf")]
    assert "ip_link" in {f.code for f in a.findings}


def test_archive_with_a_password():
    data = bytearray(archive("bill.txt"))
    for mark, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        data[data.index(mark) + offset] |= 1
    a = analyse(mail("Password: 1234", files=[("bill.zip", bytes(data))]))
    assert [(f.code, f.points) for f in a.findings] == [("locked", 40)]


def test_macro_that_starts_alone():
    found = _macros(b'Attribute VB_Name = "M"\nSub AutoOpen()\n  Shell "calc.exe"\nEnd Sub\n', "a.bas")
    assert any(m.startswith("AutoOpen") for m in found)


@pytest.mark.parametrize(("data", "expected"), [(b"MZ", "program"), (b"%PDF-1", "pdf"), (b"PK\x03\x04broken", "zip"), (b"<!DOCTYPE html>", "html"),
                                                (b"", ""), (b"hello", "")])
def test_real_type_of_a_file(data, expected):
    assert kind(data) == expected


# ---------------------------------------------------------------- damaged or hostile input

@pytest.mark.parametrize("raw", [b"", b"hello", b"\x00\xff" * 500, b"PK\x03\x04"])
def test_not_an_email(raw):
    with pytest.raises(ValueError, match="not an email"):
        analyse(raw)


@pytest.mark.parametrize("raw", [
    b"From: a@b.example\nContent-Type: text/plain; charset=nothing\n\nhi", b"Subject: =?bad?q?x?=\n\n",
    b"From: \nContent-Type: multipart/mixed\n\n--x", b"From: a@b.example\nContent-Type: text/html\n\n<a href='http://[::'>x</a><form action>"])
def test_damaged_emails_do_not_stop_the_program(raw):
    a = analyse(raw)
    assert report(a) and export.to_json(a)


def test_mbox_line_is_ignored():
    assert analyse(b"From someone Mon Dec 14\n" + mail()).mail.sender == "news@shop.example"


# ---------------------------------------------------------------- DKIM

@pytest.fixture(scope="module")
def signed():
    import dkim
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(65537, 2048)
    private = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.TraditionalOpenSSL, s.NoEncryption())
    public = base64.b64encode(key.public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo))
    raw = mail(auth="").replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return dkim.sign(raw, b"s1", b"shop.example", private) + raw, lambda name, timeout=5: b"v=DKIM1; k=rsa; p=" + public


def test_good_signature(signed):
    a = analyse(signed[0])
    verify(a, signed[1])
    assert (a.auth.dkim, a.auth.dkim_domain) == ("pass", "shop.example")


def test_changed_email_breaks_the_signature(signed):
    a = analyse(signed[0].replace(b"Monday", b"Friday"))
    verify(a, signed[1])
    assert a.auth.dkim == "fail"
    assert "spf_dkim_fail" in {f.code for f in a.findings}


# ---------------------------------------------------------------- exports

def test_sigma_rules_are_valid():
    text = export.to_sigma(analyse((SAMPLES / "bank_link.eml").read_bytes())) + "---\n" + export.to_sigma(analyse((SAMPLES / "invoice_script.eml").read_bytes()))
    rules = SigmaCollection.from_yaml(text).rules
    assert [r.logsource.category for r in rules] == ["dns_query", "file_event"]
    assert "secure-login.northbank-verify.example" in text and "invoice_2026.vbs" in text


def test_known_sites_are_never_blocked():
    a = analyse(mail("You have won. Verify your account", html='<a href="https://www.google.com/x">a</a><a href="https://evil.top/x">b</a>'))
    assert [i["value"] for i in export.indicators(a) if i["type"] == "domain"] == ["evil.top"]


def test_nothing_to_look_for_in_a_good_email():
    a = analyse(mail(html='<a href="https://shop.example/">x</a>'))
    assert export.indicators(a) == [] and export.to_sigma(a) == ""


def test_csv_cannot_run_a_formula():
    a = analyse(mail(files=[("=cmd()|x.js", b"x")]))
    values = [r[1] for r in csv.reader(io.StringIO(export.to_csv(a)))]
    assert "'=cmd()|x.js" in values


def test_soc_alert():
    alert = export.to_soc(analyse((SAMPLES / "bank_link.eml").read_bytes()))
    assert alert["gravite"] == "elevee" and alert["mitre"].startswith("T1566") and len(alert["regle"]) <= 40
    assert "hxxp" not in alert["description"] and "northbank-verify[.]example" in alert["description"]


# ---------------------------------------------------------------- web page and commands

@pytest.fixture
def client():
    return create_app().test_client()


def test_pages(client):
    assert client.get("/").status_code == 200
    page = client.get("/sample/bank_link")
    assert page.status_code == 200 and b"A link imitates NorthBank" in page.data
    assert "default-src 'none'" in page.headers["Content-Security-Policy"]
    assert client.get("/sample/..%2f..%2fREADME").status_code == 404


def test_upload(client):
    def send(data):
        return client.post("/analyse", data={"email": (io.BytesIO(data), "a.eml")})
    assert b"No sign of phishing" in send(mail()).data
    assert send(b"hello").status_code == 400
    assert client.post("/analyse").status_code == 400


def test_the_email_cannot_write_in_the_page(client):
    raw = mail("<script>alert(1)</script>", html='<a href="https://x.top/&quot;><script>alert(2)</script>">a</a>', subject="<img src=x onerror=alert(3)>",
               sender='"<b>x</b>" <x@shop.example>', files=[("<svg onload=alert(4)>.js", b"x")])
    page = client.post("/analyse", data={"email": (io.BytesIO(raw), "a.eml")}).data.decode()
    assert "<script" not in page and "<img" not in page and "<svg" not in page and "<b>x</b>" not in page
    assert not re.search(r'href="(?!/|data:)', page)          # no link of the email can be clicked


def test_commands(tmp_path, capsys):
    good, bad = tmp_path / "good.eml", SAMPLES / "bank_link.eml"
    good.write_bytes(mail())
    assert main(["check", str(good), "--exit-code"]) == 0
    assert main(["check", str(good), str(bad), "--exit-code", "--sigma", str(tmp_path / "r"), "--report", str(tmp_path / "h")]) == 2
    assert len(list((tmp_path / "r").glob("*.yml"))) == 1 and len(list((tmp_path / "h").glob("*.html"))) == 2
    capsys.readouterr()
    assert main(["check", str(bad), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "phishing"
    assert main(["check", str(tmp_path / "missing.eml")]) == 3


# ---------------------------------------------------------------- mistakes found on real emails, that must not come back

@pytest.mark.parametrize("text", [
    "Thank you to every contributor of this release.",
    "Please reply immediately after the meeting if the room changes.",
    "The winner of the design contest speaks on Friday.",
])
def test_ordinary_words_are_not_accused(text):
    assert analyse(mail(text)).verdict == "clear"


def test_mailing_list_that_answers_to_the_list():
    raw = mail(sender="Sara <sara@shop.example>", Reply_To="dev@lists.project.example", List_Id="<dev.lists.project.example>",
               List_Post="<mailto:dev@lists.project.example>")
    assert "reply_elsewhere" not in codes(raw)


def test_search_box_is_not_a_password_form():
    box = '<form action="https://shop.example/find"><input type="text" name="q"><input type="submit" value="Search"></form>'
    trap = '<form action="https://other.example/x"><input type="password" name="password"></form>'
    assert "form" not in codes(mail(html=box))
    assert "form" in codes(mail(html=trap))


@pytest.mark.parametrize("host", ["www.amazon.de", "lindows.com", "qmail.org", "revolution-os.com"])
def test_real_names_close_to_a_brand(host):
    """The name can be noted, but it is never enough to accuse an email."""
    assert analyse(mail(html=f'<a href="https://{host}/news">Read the news</a>')).verdict == "clear"


def test_a_check_that_is_missing_is_not_a_failure():
    raw = mail(auth="mx.reader.example; dkim=pass header.d=shop.example")
    assert not codes(raw) & {"no_auth", "spf_dkim_fail", "dmarc_fail"}


def test_signature_check_replaces_every_sender_reason():
    source = (Path(__file__).parent.parent / "phishing" / "checks.py").read_text(encoding="utf-8")
    body = source[source.index("def sender("):source.index("\ndef ", source.index("def sender(") + 5)]
    assert set(re.findall(r'Finding\("(\w+)"', body)) <= SENDER
