<div align="center">

# 🎣 Phishing-Analyzer

**Give it a suspicious email. It says if it is phishing, why, and what to look for on your computers.**

[![tests](https://github.com/Yassinewex/Phishing-Analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/Phishing-Analyzer/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![Sigma](https://img.shields.io/badge/Sigma-rules-1F6FEB)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C0392B)
![Privacy](https://img.shields.io/badge/emails-stay%20on%20your%20computer-2EA44F)

<img src="docs/images/chain.svg" alt="A phishing email gives a list of sites to Cloud-SOC and rules to Detection-Lab. Cloud-SOC reads the logs of Azure and of the Windows servers. Every project sends its alerts to the SOC" width="900">

[Try it](#-try-it) · [Screenshots](#-screenshots) · [What it checks](#-what-it-checks) · [Results](#-results-on-real-emails) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 Overview
Most attacks start with an email. When someone reports one, an analyst has to answer three questions quickly:

| Question | What the program gives |
|---|---|
| **Is it phishing?** | A verdict and a score from 0 to 100 |
| **Why?** | Every reason, in plain words, with the proof from the email |
| **Did someone click?** | Sigma rules that find the computers that opened the link or saved the file |

There is no artificial intelligence and no online service. Each point of the score comes from a rule that you can read, and the email never leaves your computer. Links are never opened and attachments are never run.

---

## 🚀 Try it

You need Python 3.11 or newer.

```
git clone https://github.com/Yassinewex/Phishing-Analyzer
cd Phishing-Analyzer
pip install -r requirements.txt
python -m phishing web
```

Open **http://127.0.0.1:8025** and click one of the eight examples, or choose your own `.eml` file.

> **Where do I get an .eml file?** Gmail: open the email, menu ⋮, *Download message*. Outlook: *Save as*.

### From the command line

```
python -m phishing check samples/bank_link.eml
```
```
PHISHING  100/100   “Urgent: your account will be suspended”  from security@northbank.example
  +45  The sender address is not proven
       SPF softfail, DKIM none, DMARC fail (checked by mx.northbank.example)
  +40  A link imitates NorthBank
       hxxps://secure-login[.]northbank-verify[.]example/session?id=8841
  +35  The link does not go where it says
       Shown: www.northbank.example  Real: secure-login[.]northbank-verify[.]example
  +15  Asks for a password, a code or an identity check
       “verify your account”
  +10  Pushes you to act fast
       “urgent”
       “will be suspended”
       “unusual activity”
```

| Option | Result |
|---|---|
| `--report FOLDER` | HTML report |
| `--sigma FOLDER` | Sigma rules for Detection-Lab or your SIEM |
| `--json` | Full result for another program |
| `--soc URL` | Alert in my [SOC platform](https://github.com/Yassinewex/SOC) (token in the `SOC_TOKEN` variable) |
| `--dkim` | Checks the signature again now, with the public key of the domain |
| `--exit-code` | Returns 1 if suspicious, 2 if phishing |

---

## 📸 Screenshots

**The verdict and the reasons**

<img src="docs/images/report.png" alt="Report: phishing, score 100 of 100, with five reasons and their proof" width="860">

**The home page**

<img src="docs/images/home.png" alt="Home page: choose an email file or try one of the eight examples" width="860">

---

## 🔍 What it checks

| Part of the email | Tricks it finds |
|---|---|
| 👤 **Sender** | Failed SPF, DKIM or DMARC · imitated names (`paypa1.com`, Cyrillic letters) · a brand name with an unrelated address · answers sent to someone else |
| 🔗 **Links** | Text that shows one address and opens another · IP addresses · shortened links · links hidden in **QR codes** and PDF files · links rewritten by Outlook or Proofpoint, which it decodes |
| 📎 **Attachments** | Programs and scripts · false documents (`invoice.pdf.exe`) · macros · archives with a password · web pages that ask for a password |
| ✍️ **Words** | Urgency, password requests, false gifts, false bosses, “move this out of junk”, in English, French, Arabic, German, Spanish, Portuguese, Dutch and Italian |

Under 25 points the email is clear, from 25 it is suspicious, from 60 it is phishing. These limits, your own domains and the list of brands are in [`phishing/settings.yml`](phishing/settings.yml).

---

## 📊 Results on real emails

The checks were improved with one set of real emails, then measured on **other emails, that were not used to improve them**:

| Emails of the exam | Number | Marked phishing or suspicious |
|---|---|---|
| 🎣 Real phishing and scams, collected by [phishing_pot](https://github.com/rf-peixoto/phishing_pot) | 1,418 | **77%** (higher is better) |
| ✉️ Ordinary emails, from 2002 and 2026 | 2,785 | **0.6%** (lower is better), none called phishing |
| 📰 Commercial newsletters, from 2002 | 125 | **15%** (lower is better) |

The same measure runs again after [each change](https://github.com/Yassinewex/Phishing-Analyzer/actions/workflows/tests.yml), and the build fails if the results get worse.

**What to know before you trust it**
- About one bad email in four gets through. In the emails used for the study, many of them were advertising or gambling: no false bank, no trap in the link, nothing to prove. “No sign of phishing” does not mean “safe”.
- Newsletters are the hardest good emails, because they use the same tricks: counted links, offers, urgency.
- The good emails come from public archives and mailing lists. A company mailbox can give other numbers.
- A real account that was stolen sends emails that pass every sender check. Only the words and links can betray it.

---

## 🧩 With my other projects

| Project | Its part |
|---|---|
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | Attacks a web app like a hacker before launch and gives a ship / don't-ship verdict (DAST) |
| 🎣 **Phishing-Analyzer** | Reads the email and writes the rules |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | Runs these rules on Windows events and shows who clicked and what happened next |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | Watches Azure and Microsoft 365 with Microsoft Sentinel, together with the servers of the office |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | Receives all the alerts, for triage and investigation |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | Attacks a lab Active Directory, starting from the phishing click, and measures the defense |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | Hardens the cloud before an attack: finds misconfigurations and the fix |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | Blocks vulnerable code before it ships: SAST, deps, containers (DevSecOps) |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | The Windows network to protect |

Try the link between the first two. Put both projects in the same folder, then:

```
cd Phishing-Analyzer
python -m phishing check samples/bank_link.eml samples/invoice_script.eml --sigma ../rules

cd ../Detection-Lab
pip install -r requirements.txt
python -m detectionlab demo --rules ../rules
```

Detection-Lab now shows **Phishing link clicked**: an attack that it cannot see without the rule made from the email.

---

## ✅ Tests

| Test | What is checked |
|---|---|
| 109 unit tests, on Linux and Windows | Every trick above, damaged files, and that an email cannot write code in the report |
| Real emails | The table above |
| With Detection-Lab | The rules find the click in real Windows events |

## 🗂️ Files

```
phishing/   message: opens the email · checks: the reasons · domains: imitated names
            export: Sigma, CSV, JSON, SOC · web: the page · settings.yml: everything to adjust
samples/    eight invented emails, six bad and two good
tests/      unit tests and the measure on real emails
```

## 🎓 Skills shown
Email security (SPF, DKIM, DMARC) · Phishing analysis · Threat indicators · Sigma · MITRE ATT&CK · Python · Secure web development · Honest measurement of a detection tool
