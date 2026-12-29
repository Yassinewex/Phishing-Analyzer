"""The checks. Each one looks at one thing and explains what it found, in plain words."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .domains import SETTINGS, belongs, imitates, is_ip, readable, registered
from .message import Attachment, Email, Link

LINK, FILE, SPOOF = "T1566.002", "T1566.001", "T1656"
RUNS = {"exe", "scr", "com", "pif", "cpl", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk",
        "reg", "chm", "application", "appx", "msix", "scf", "url", "library-ms", "search-ms"}
CONTAINERS = {"iso", "img", "vhd", "vhdx", "one", "ace", "cab", "arj"}
DOCUMENTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt", "csv", "odt"}

# English, French, German, Portuguese, Spanish, Dutch, Italian and Arabic
WORDS = {
    "pressure": (10, "Pushes you to act fast", r"""
        \burgent|(act|respond|reply|call|click|verify|log ?in|contact us) immediately|within (24|48|72|\d+) ?(hours|hrs|h)\b|(will|has) be(en)? (suspended|closed|locked|deactivated|terminated|limited|restricted)
        |final (notice|warning|reminder|attempt)|last (chance|warning|reminder)|act now|expires? (today|soon|in)|unusual (activity|sign.?in)|suspicious activity
        |action required|(package|parcel|delivery|payment|order|account) (is |was |has been )?(on hold|failed)|delivery (attempt|problem)|account (locked|on hold|suspended)|avoid (suspension|interruption|closure)
        |imm[ée]diatement|sous (24|48|72) ?h|\b(compte|carte|acc[èe]s) (est |a [ée]t[ée] |sera )?(suspendu|bloqu[ée])|dernier (rappel|avis|avertissement)
        |expire (aujourd|dans)|activit[ée] (inhabituelle|suspecte)
        |\bdringend|sofort (handeln|best[äa]tigen)|letzte (mahnung|erinnerung|chance|warnung)|(konto|zugang|karte) (wurde |wird )?(gesperrt|eingeschr[äa]nkt)
        |innerhalb von \d+ (stunden|tagen)|l[äa]uft (heute |bald )?ab\b|nur (noch )?heute
        |\burgente\b|[úu]ltim[oa] (aviso|chance|dia|oportunidade)|aviso (importante|final)|(conta|cuenta|cart[ãa]o|tarjeta) (foi |ser[áa] |ha sido )?(bloquead|suspens|suspendid)[ao]
        |evite (o bloqueio|a suspens|multa)|\bregularize\b|em (24|48) horas|en (24|48) horas|expira hoje|pend[êe]ncia
        |\bdringende?\b|laatste (herinnering|kans|waarschuwing)|(rekening|account) (is |wordt )?geblokkeerd|binnen (24|48) uur
        |ultimo avviso|(conto|account) (è stato |sarà )?(sospeso|bloccato)|entro (24|48) ore
        |عاجل|فور[اً]|خلال \d+ ساعة|سيتم (إيقاف|تعليق|إغلاق)|آخر تنبيه"""),
    "secret": (15, "Asks for a password, a code or an identity check", r"""
        (verify|confirm|update|validate|restore|unlock|re-?activate) (your|the) (account|identity|information|password|details|billing|payment|mailbox|wallet|device|e-?mail)
        |(enter|provide|submit) your (password|pin|card|credentials)|(sign|log) ?in to (verify|confirm|restore|keep|avoid|view)|seed phrase|recovery phrase
        |(connect|secure|synchroni[sz]e) your wallet|password (will expire|expires|expired|has expired)|keep (the |your )?(same|current) password
        |(your )?login details?\W{1,30}user ?name|mise à jour (de )?(vos|votre) (compte|dossier|informations?|donn[ée]es|carte)
        |(v[ée]rifi|confirm|valid|r[ée]activ|mett)\w* (vos|votre|à jour (vos|votre)) (compte|identit[ée]|informations?|mot de passe|coordonn[ée]es|donn[ée]es)
        |(best[äa]tigen|aktualisieren|verifizieren|[üu]berpr[üu]fen) sie (ihre?n?|jetzt ihre?n?|bitte ihre?n?) (konto|daten|identit[äa]t|angaben|zahlung\w*|passwort|e-?mail\S*)
        |(ihr|ihre) (konto|daten|identit[äa]t|angaben|zugang) (zu )?(best[äa]tigen|aktualisieren|verifizieren)
        |(atuali[zs]|confirm|verifi|valid|desbloque)\w* (seu|sua|seus|suas|tu|tus|su|sus) (conta|cuenta|dados|datos|cadastro|identidade|identidad|senha|contrase[ñn]a|cart[ãa]o)
        |(bevestig|verifieer|controleer|update) (uw|je) (account|gegevens|identiteit|rekening)
        |(conferm|verific|aggiorn)\w* (i tuoi|il tuo|la tua|i suoi|il suo) (dati|conto|account|identità)
        |(تأكيد|تحديث|تفعيل) (حسابك|الحساب|هويتك|بياناتك|معلوماتك)|كلمة (السر|المرور)"""),
    "money": (10, "Talks about money that you owe or that waits for you", r"""
        (unpaid|overdue|outstanding) (invoice|bill|balance|payment)|(wire|bank) transfer|change of bank (details|account)|new bank (details|account)
        |(tax|vat) refund|inheritance|next of kin|customs (fee|duty|charge)|(bitcoin|btc|usdt) (wallet|address|payment)|payment (declined|failed|problem)
        |(million|\d{3},\d{3}) (us )?(dollars|euros?|usd)|(loan|credit) (offer|approved|approval)|subscription (has )?(expired|been renewed|renewal)
        |facture (impay[ée]e|en attente)|\bremboursement|frais de (douane|livraison)|coordonn[ée]es bancaires
        |zahlungs(best[äa]tigung|aufforderung|zentrum)|offene (rechnung|zahlung)|r[üu]ckerstattung|zahlung (fehlgeschlagen|abgelehnt|ausstehend)
        |efetue o pagamento|taxa (de|alfandeg)|alfandeg|\btributos?\b|\bboleto\b|reembolso|pagamento pendente|fiscaliza[çc][ãa]o|pago pendiente
        |openstaande (rekening|factuur|betaling)|pagamento (rifiutato|non riuscito)|rimborso
        |فاتورة|تحويل بنكي|رسوم (الشحن|الجمارك)"""),
    "gift": (25, "Promises a gift, a prize or easy money", r"""
        gift ?cards?|you('ve| have| are) (won|been (selected|chosen)|a winner|the winner)|claim (your|my|it|now)\b|\blottery|\bjackpot|(lucky|our|a|the|selected) winner\b|free (spins?|gift|bonus|money|crypto|btc)
        |\bcasino|no deposit|(welcome|deposit|exclusive|your) bonus|bonus code|\bairdrop|(your|free|exclusive) rewards?|cash ?prize|double your|guaranteed (profit|income|return)
        |vous avez (gagn[ée]|[ée]t[ée] (s[ée]lectionn|choisi))|cadeau (gratuit|offert)|tirage au sort
        |gewinnspiel|(sie haben|du hast) gewonnen|freispiele|(willkommens|einzahlungs)?bonus (sichern|von|bis)|gutschein|\bgratis\b|keine einzahlung|geschenk(karte)?\b
        |voc[êe] (ganhou|foi (selecionad|contemplad))|\bpr[êe]mio\b|\bresgat[ea]|has ganado|\bpremio\b|\bgratuit[oa]\b|recompensas?
        |\bprijs\b|cadeaubon|hai vinto|buono (regalo|sconto)
        |جائزة|ربحت|هدية"""),
    "leave_spam": (30, "Asks you to take it out of the junk folder", r"""
        (move|drag) (this|the) (e-?mail|message|mail)\b[^.]{0,30}\b(in)?to (your |the )?(primary |main )?inbox|(mark|report) (this|it)[^.]{0,25} as (not|safe|no) ?(spam|junk)?\b
        |link(s)? (do(es)? not|don't|doesn't) work[^.]{0,30}(move|inbox)|verschieben sie[^.]{0,60}posteingang|d[ée]placez[^.]{0,50}bo[îi]te de r[ée]ception
        |mov[ae][^.]{0,50}(caixa de entrada|bandeja de entrada)|verplaats[^.]{0,50}(postvak in|inbox)|sposta[^.]{0,50}posta in arrivo"""),
    "charge": (20, "Announces a payment or money that you do not expect", r"""
        if you (did not|didn't|have not|haven't) (authori[sz]ed?|made?|placed?|request(ed)?|recogni[sz]ed?) (this|the)|(cancel|dispute) (this|the) (order|charge|payment|subscription)\b
        |(will be|has been|was) (charged|debited|deducted) (from|to) your|(\$|€|£|usd|btc|eth|usdt) ?\d[\d.,]*[^.]{0,50}\b(is |are )?(waiting|pending|withdraw(al)?|ready to|credited|unclaimed)
        |\d[\d.,]* ?(\$|€|£|usd|btc|eth|usdt|dollars|euros)\b[^.]{0,50}\b(is |are )?(waiting|pending|withdraw(al)?|ready to|credited|unclaimed)
        |si vous n'(avez pas|[êe]tes pas) [^.]{0,30}(autoris|command|effectu)|compte personnel de formation|falls sie (diese|den)[^.]{0,30}nicht (autorisiert|get[äa]tigt)
        |caso (voc[êe] )?n[ãa]o (reconhe[çc]a|tenha (autorizado|feito))"""),
    "favour": (20, "Asks for a discreet favour", r"""
        (buy|purchase|get|need|send)\b[^.]{0,60}\bgift ?cards?|are you (available|at your desk|in the office)( right)? now|keep (this|it) (confidential|between us|quiet|a secret)
        |(can(no|')t|unable to) (talk|take (a )?calls?|be reached by phone)|only (reply|answer) by e-?mail|scratch the (back|code)
        |(ach[èe]te[rz]?|acheter)\b[^.]{0,60}cartes? cadeaux?|reste entre nous|je suis en r[ée]union|بطاقات? (هدايا|هدية)"""),
}
WORDS = {k: (p, t, re.compile("".join(x.strip() for x in w.splitlines()), re.IGNORECASE)) for k, (p, t, w) in WORDS.items()}


@dataclass
class Finding:
    """One reason. points > 0 makes the email more suspicious, 0 is only information."""

    code: str
    title: str
    why: str
    points: int
    technique: str = ""
    evidence: list[str] = field(default_factory=list)


@dataclass
class Authentication:
    """What the receiving mail server said about the sender."""

    spf: str = ""
    dkim: str = ""
    dmarc: str = ""
    checked_by: str = ""
    dkim_domain: str = ""

    @property
    def known(self) -> bool:
        return bool(self.checked_by)


def authentication(mail: Email) -> Authentication:
    """Read the first Authentication-Results header: it was added last, by the server that received the email."""
    values = mail.header("Authentication-Results")
    if not values:
        spf = next((m[1].lower() for v in mail.header("Received-SPF") if (m := re.match(r"\s*(\w+)", v))), "")
        return Authentication(spf=spf, checked_by="Received-SPF") if spf else Authentication()
    value = values[0]
    found = {k: (m[1].lower() if (m := re.search(rf"\b{k}\s*=\s*(\w+)", value, re.IGNORECASE)) else "") for k in ("spf", "dkim", "dmarc")}
    if len(re.findall(r"\bdkim\s*=\s*pass", value, re.IGNORECASE)):          # several signatures: one good one is enough
        found["dkim"] = "pass"
    domain = re.search(r"dkim\s*=\s*pass[^;]*?header\.[di]=@?([\w.-]+)", value, re.IGNORECASE)
    return Authentication(**found, checked_by=value.split(";")[0].split()[0] if value.split(";")[0].split() else "unknown",
                          dkim_domain=domain[1].lower() if domain else "")


def proven(mail: Email, auth: Authentication) -> bool:
    """Is it certain that the email comes from the domain shown?"""
    own = registered(mail.sender_domain)
    return bool(own) and (auth.dmarc == "pass" or (auth.dkim == "pass" and registered(auth.dkim_domain) == own))


def sender(mail: Email, auth: Authentication) -> list[Finding]:
    out, domain, own = [], mail.sender_domain, registered(mail.sender_domain)
    if not domain:
        return [Finding("no_sender", "No sender address", "A normal email always has the address of its sender.", 25, SPOOF)]
    results = f"SPF {auth.spf or 'not checked'}, DKIM {auth.dkim or 'not checked'}, DMARC {auth.dmarc or 'not checked'} (checked by {auth.checked_by})"
    if auth.dmarc == "fail":
        points = 45 if belongs(domain, SETTINGS["organization"]) else 30
        out.append(Finding("dmarc_fail", "The sender address is not proven",
                           f"The email says it comes from {domain}, but it did not pass the checks of {domain}. Anybody can write a false sender address.",
                           points, SPOOF, [results]))
    elif auth.known and not proven(mail, auth):
        if auth.spf in ("fail", "softfail") or auth.dkim in ("fail", "permerror"):
            out.append(Finding("spf_dkim_fail", "The sending server is not approved", f"{domain} did not approve the server that sent this email, "
                               "or the email was changed on its way.", 15 if auth.dkim == "pass" else 25, SPOOF, [results]))
        elif auth.dmarc in ("none", "permerror", "temperror") and auth.spf in ("none", "neutral") and auth.dkim in ("none", ""):
            out.append(Finding("no_auth", "The domain of the sender protects nothing", f"{domain} gives no way to check who sends in its name.", 10, SPOOF, [results]))

    if "." not in domain:
        out.append(Finding("bad_sender", "The sender address cannot exist", f"“{domain}” is not a complete domain. Nobody can answer this address.", 25, SPOOF, [mail.sender]))
    elif belongs(domain, SETTINGS["free_hosting"]):
        out.append(Finding("free_sender", "Sent from a free service", "Anybody can create this kind of address in a minute, without giving a name.", 25, SPOOF, [mail.sender]))
    elif own.rsplit(".", 1)[-1] in SETTINGS["cheap_endings"]:
        out.append(Finding("cheap_sender", f"Sender address in .{own.rsplit('.', 1)[-1]}", "These names cost almost nothing. Phishing uses them much more than companies do.",
                           25 if own.rsplit(".", 1)[-1] in SETTINGS["cheapest_endings"] else 15, SPOOF, [mail.sender]))
    if not mail.to:
        out.append(Finding("hidden_reader", "The email does not say who it is for", "The same message was sent to many people without showing it.", 5, SPOOF))
    if re.search(r"[\u2190-\u2bff\U0001f000-\U0001faff]", mail.sender_name):
        out.append(Finding("symbols", "Symbols in the name of the sender", "Symbols and emojis imitate the mark of a verified account.", 10, SPOOF, [mail.sender_name]))
    if copy := imitates(domain):
        out.append(Finding("sender_imitates", f"The sender address imitates {copy[0]}", f"{copy[1]}.", copy[2], SPOOF, [mail.sender]))
    shown = re.search(r"[\w.+-]+@([\w-]+\.[\w.-]+)", mail.sender_name)
    if shown and registered(shown[1]) != own:
        out.append(Finding("name_is_address", "The name shows another address", "The name of the sender contains an address that is not the real one. "
                           "Many mail programs show only the name.", 25, SPOOF, [f"Shown: {shown[0]}", f"Real: {mail.sender}"]))
    elif not copy and (brand := _brand_in(mail.sender_name)) and not belongs(domain, SETTINGS["brands"][brand]):
        points = 20 if brand in SETTINGS["common_words"] else 35 if belongs(domain, SETTINGS["free_mail"]) or (auth.known and not proven(mail, auth)) else 25
        out.append(Finding("name_is_brand", f"Calls itself {brand} but writes from another domain", f"{brand} does not send its emails from {domain}.",
                           points, SPOOF, [f"{mail.sender_name} <{mail.sender}>"]))
    if mail.reply_to and "@" in mail.reply_to:
        answer = registered(mail.reply_to.rsplit("@", 1)[1])
        group = {registered(m) for h in ("List-Post", "List-Id") for v in mail.header(h) for m in re.findall(r"[\w-]+(?:\.[\w-]+)+", v.lower())}
        if answer != own and answer not in group:       # a mailing list asks to answer to the list
            free = belongs(answer, SETTINGS["free_mail"]) and not belongs(domain, SETTINGS["free_mail"])
            out.append(Finding("reply_elsewhere", "Your answer would go to someone else", "The answer address is on another domain than the sender."
                               + (" It is a free mailbox." if free else ""), 20 if free else 10, SPOOF, [f"From: {mail.sender}", f"Answer to: {mail.reply_to}"]))
    return out


def _brand_in(text: str) -> str | None:
    text = f" {text.lower()} "
    return next((b for b in SETTINGS["brands"] if re.search(rf"(?<![\w-]){re.escape(b.lower())}(?![\w-])", text)), None)


def _shown_host(text: str) -> str:
    """Domain written in the visible text of a link, if the text is an address."""
    m = re.fullmatch(r"\s*(?:https?://)?((?:[\w-]+\.)+[a-z]{2,24})(?:[/?#:]\S*)?\s*", text, re.IGNORECASE)
    return m[1].lower() if m and "@" not in text else ""


def links(mail: Email, auth: Authentication) -> list[Finding]:
    groups: dict[str, Finding] = {}
    trusted = proven(mail, auth)

    def add(code, title, why, points, evidence):
        f = groups.setdefault(code, Finding(code, title, why, points, LINK))
        f.points = max(f.points, points)
        if evidence not in f.evidence and len(f.evidence) < 5:
            f.evidence.append(evidence)

    for link in mail.links:
        address = defang(link.url)
        if re.match(r"(javascript|data):", link.url, re.IGNORECASE):
            if not link.url.lower().startswith(("data:image", "javascript:void", "javascript:;")):
                add("code_link", "A link that contains code", "This link runs code instead of opening a page.", 40, address[:120])
            continue
        host = link.host
        if not host:
            continue
        own = registered(host)
        shown = _shown_host(link.text)
        if shown and registered(shown) != own and not belongs(own, [registered(shown)]):
            # Newsletters send links through a counting service: less serious when the sender is proven
            same = trusted and registered(shown) == registered(mail.sender_domain)
            add("link_lies", "The link does not go where it says", "The text shows one address, but the link opens another.",
                5 if same else 15 if trusted or (not auth.known and registered(shown) == registered(mail.sender_domain)) else 35 if auth.known else 20, f"Shown: {shown}  Real: {defang(host)}")
        if is_ip(host):
            add("ip_link", "Link to a bare number instead of a name", "Real companies use a name, not an IP address.", 30, address)
        if copy := imitates(host):
            hosted = belongs(host, SETTINGS["free_hosting"])
            if not (trusted and own == registered(mail.sender_domain)):
                add("link_imitates", f"A link imitates {copy[0]}", f"{copy[1]}." + (" The page is on a free service." if hosted else ""), copy[2], address)
        if "@" in link.url.split("//", 1)[-1].split("/", 1)[0]:
            add("userinfo", "Address with a trap", "Everything before the @ is ignored. The real site comes after it.", 30, address)
        if belongs(host, SETTINGS["shorteners"]):
            add("short_link", "Shortened link", "The real destination is hidden.", 12, address)
        elif belongs(host, SETTINGS["free_hosting"]):
            add("free_page", "Page on a free service", "Anybody can publish a page there without giving a name. Normal companies use their own site.", 15, address)
        elif own.rsplit(".", 1)[-1] in SETTINGS["cheap_endings"] and own != registered(mail.sender_domain):
            add("cheap_link", f"Link in .{own.rsplit('.', 1)[-1]}", "These names cost almost nothing. Phishing uses them much more than companies do.", 15, address)
        if any(to in link.url.lower() for to in mail.to) and not trusted:
            hidden = any(to in link.url.lower().partition("#")[2] for to in mail.to)       # only phishing pages need it there
            add("knows_you", "The link contains your address", "The site would know who clicked, and can show your address to look real.", 20 if hidden else 5, address)
        if link.where == "QR code":
            add("qr_link", "Link hidden in a QR code", "A QR code moves you to your phone, out of the protection of your work computer.", 30, address)
        if link.where == "form" and mail.asks_data:       # a search box is not a trap
            add("form", "A form sends what you type to someone", "The answer would go directly to this address.", 25, address)
        if re.search(r"\.(exe|scr|msi|js|vbs|hta|iso|img|lnk|bat|cmd|ps1|zip|rar|7z)$", link.url.split("?")[0], re.IGNORECASE):
            add("download_link", "Link that downloads a program or an archive", "Malware is often sent as a link, because the mail filter cannot open it.", 15, address)
    if mail.password_form:
        groups["password_form"] = Finding("password_form", "Asks for a password inside the email", "No serious service does this.", 40, LINK)
    return list(groups.values())


def content(mail: Email, auth: Authentication) -> list[Finding]:
    text = f"{mail.subject}\n{mail.text}"[:50_000]
    out = []
    for code, (points, title, pattern) in WORDS.items():
        found = list(dict.fromkeys(" ".join(m[0].split()).lower() for m in pattern.finditer(text)))
        if found:
            why = {"pressure": "Fear and hurry stop people from thinking. It is the most common trick.",
                   "secret": "This is what the attacker wants to obtain.",
                   "money": "A subject that makes people react before they check.",
                   "gift": "Something for nothing is the oldest bait. A real gift does not need your card or your password.",
                   "leave_spam": "Links are blocked in the junk folder. An honest sender has no reason to ask this.",
                   "charge": "You are meant to call or click quickly to stop it, or to receive it.",
                   "favour": "A false boss or colleague asks for something quickly, in secret, and avoids the phone."}[code]
            if code == "gift" and len(found) == 1 and proven(mail, auth):       # shops send offers too
                points -= 10
            out.append(Finding(code, title, why, points, "T1598", [f"“{x}”" for x in found[:4]]))
    if mail.images and len(re.sub(r"\s", "", mail.text)) < 60 and mail.links:
        out.append(Finding("image_only", "The message is a picture", "Text in a picture cannot be read by the mail filter.", 10, LINK))
    return out


def attachments(mail: Email) -> list[Finding]:
    out = []
    for a in mail.attachments:
        out += _attachment(a, mail)
    return out


def _attachment(a: Attachment, mail: Email) -> list[Finding]:
    out, parts = [], a.name.lower().split(".")
    where = [a.name]
    if a.extension in RUNS or a.kind in ("program", "shortcut"):
        out.append(Finding("runs", "Attachment that runs a program", f"{a.name} does something as soon as it is opened. A document does not need that.", 55, FILE, where))
    elif a.extension in CONTAINERS or a.kind == "disk image":
        out.append(Finding("container", "Attachment that hides other files", "This format is rare in emails. It is used to get around the warnings of Windows.", 35, FILE, where))
    if len(parts) > 2 and parts[-1] in RUNS | CONTAINERS | {"html", "htm"} and parts[-2].strip() in DOCUMENTS:
        out.append(Finding("two_extensions", "File name made to deceive", f"It looks like a {parts[-2].strip()} file, but it is a {parts[-1]} file.", 30, FILE, where))
    if "\u202e" in a.name:
        out.append(Finding("reversed_name", "File name written backwards", "A hidden character reverses the end of the name, to hide its real type.", 50, FILE, where))
    if a.kind == "program" and a.extension in DOCUMENTS:
        out.append(Finding("disguised", "Program disguised as a document", "The first bytes of the file are those of a Windows program.", 40, FILE, where))
    if a.kind == "html" or a.extension in ("html", "htm", "shtml", "xhtml", "svg"):
        points = 20 + 35 * a.password_form + 20 * (a.script and not a.password_form)
        why = "It opens a page from your own computer, so there is no address to check."
        why += " This one asks for a password." if a.password_form else " This one contains code." if a.script else ""
        out.append(Finding("html_file", "Web page as an attachment", why, points, FILE, where))
    if a.macros:
        auto = any(m.lower().startswith(("auto", "document_", "workbook_")) for m in a.macros)
        out.append(Finding("macro", "Document with a macro" + (" that starts alone" if auto else ""), "A macro is a small program inside a document.",
                           55 if auto else 30, FILE, where + a.macros[:4]))
    if a.locked:
        given = re.search(r"(password|passcode|mot de passe|كلمة (السر|المرور))\W{0,20}(is|est|:|=)?\s*\S+", mail.text, re.IGNORECASE)
        out.append(Finding("locked", "Archive with a password", "The mail filter cannot look inside." + (" The password is in the message." if given else ""),
                           40 if given else 20, FILE, where))
    bad = [n for n in a.inside if n.rsplit(".", 1)[-1].lower() in RUNS | CONTAINERS]
    if bad:
        out.append(Finding("archive_runs", "Archive that contains a program", f"{a.name} contains {bad[0]}.", 50, FILE, where + bad[:3]))
    return out


def defang(text: str) -> str:
    """Address that cannot be clicked by mistake: hxxps://site[.]com."""
    text = re.sub(r"^http", "hxxp", text, flags=re.IGNORECASE)
    head, slash, tail = text.partition("//")
    host, cut, path = tail.partition("/") if slash else head.partition("/")
    host = readable(host).replace(".", "[.]") if "@" not in host else host.replace(".", "[.]")
    return f"{head}//{host}{cut}{path}" if slash else f"{host}{cut}{path}"


def suspicious_links(mail: Email, findings: list[Finding]) -> list[Link]:
    """Links worth blocking: never the well-known sites, even if a phishing email uses them."""
    known = [d for ds in SETTINGS["brands"].values() for d in ds] + SETTINGS["free_hosting"] + SETTINGS["shorteners"] + SETTINGS["free_mail"]
    ours = SETTINGS["organization"]
    keep = []
    for link in mail.links:
        if link.host and "." in link.host and not belongs(link.host, ours):
            exact = belongs(link.host, SETTINGS["free_hosting"]) and link.host not in SETTINGS["free_hosting"]
            if exact or not belongs(link.host, known):
                keep.append(link)
    return keep
