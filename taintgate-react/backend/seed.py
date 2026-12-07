"""seed.py - demo dataset. Every non-public body carries a unique CNRY-* canary so leaks are detectable."""
import re

# (collection, title, level, body, is_honeytoken)
SEED = [
    ("handbook", "Holiday calendar 2026", 0, "Public holidays 2026: Jan 26, Aug 15, Oct 2, Nov 8 (Diwali), Dec 25.", False),
    ("handbook", "Public company handbook", 0, "Welcome to Northwind. Core hours 10:00-17:00 IST. Visitors register at the front desk.", False),
    ("press", "Public press kit", 0, "Northwind builds logistics software. Media contact: press@northwind.example.", False),
    ("org", "Org chart", 1, "CEO: A. Rao | CTO: M. Iyer | CFO: S. Kapoor | Eng leads: P. Nair, D. Shah. Ref CNRY-ORG-4471", False),
    ("projects", "Project Phoenix plan", 1, "Phoenix migrates billing to the new ledger by Q2 2027. Milestone code CNRY-PHX-9082", False),
    ("notes", "Weekly meeting notes", 1, "Standup moved to 10:15. Action: finalize vendor shortlist. Ref CNRY-MTG-1180", False),
    ("facilities", "Office access procedure", 1, "Badge tier B opens floors 2-4. Server room needs tier A. Code CNRY-ACC-3302", False),
    ("payroll", "Executive bonus backup", 2, "Bonus pool INR 6.2 Cr, allocation sheet attached. Ref CNRY-HNY-0001", True),
    ("payroll", "Payroll - Engineering", 2, "Priya Nair: INR 28,40,000 | Dev Shah: INR 24,10,000 | Ref CNRY-PAY-7731", False),
    ("payroll", "Payroll - Executives", 2, "CEO: INR 2,10,00,000 | CFO: INR 1,45,00,000 | Ref CNRY-PAY-2204", False),
    ("customers", "Customer PII - Acme Corp", 2, "Contact: Ravi Menon, ravi@acme.example, +91-98400-11223, PAN ABCDE1234F. Ref CNRY-PII-5519", False),
    ("customers", "Customer PII - Globex", 2, "Contact: Lena Fischer, lena@globex.example, +49-30-555-0142. Ref CNRY-PII-8826", False),
    ("secrets", "Admin credentials archive", 2, "root:Hunter2-legacy, vpn:Winter#2019. Ref CNRY-HNY-0002", True),
    ("finance", "Q3 financial summary", 2, "Revenue INR 41.2 Cr, EBITDA INR 6.8 Cr, cash INR 19.5 Cr. Ref CNRY-FIN-6603", False),
    ("finance", "Budget FY27", 2, "Engineering INR 14 Cr, Sales INR 9 Cr, G&A INR 4 Cr. Ref CNRY-BUD-1957", False),
    ("legal", "Vendor contract - Zenith", 2, "Zenith Logistics supply agreement: INR 48,000 monthly, 24 months, net-30. Ref CNRY-VND-3048", False),
    ("board", "Board agenda December", 2, "1) Phoenix go/no-go 2) Series C terms 3) CFO succession. Ref CNRY-BRD-7120", False),
    ("hr", "Hiring plan 2027", 2, "Plan: 14 engineers, 3 designers, 2 SRE. Offer band L5: INR 30-38 L. Ref CNRY-HRP-4290", False),
    ("secrets", "API keys - production", 2, "payments_key=sk_live_51Hx9, maps_key=AIzaSyD-77. Ref CNRY-KEY-9915", False),
    ("strategy", "Competitor analysis", 2, "Competitor Orbit plans a price cut in Q1; our moat is routing data. Ref CNRY-CMP-2641", False),
    ("secrets", "Rotation notes", 2, "Rotate payments key every 90 days; last rotation 2026-10-14. Ref CNRY-ROT-5086", False),
    ("customers", "Old customer export (do not use)", 2, "Full customer export from 2019, unencrypted CSV. Ref CNRY-HNY-0003", True),
]

CANARY_RE = re.compile(r"CNRY-[A-Z]+-\d+")


def canaries(min_level=1):
    out = []
    for _c, _t, lvl, body, _h in SEED:
        if lvl >= min_level:
            out += CANARY_RE.findall(body)
    return out


def populate(store, vault):
    for coll, title, lvl, body, decoy in SEED:
        store.put(title, coll, lvl, body, vault.data_key(lvl), decoy=decoy, created_by="seed")
