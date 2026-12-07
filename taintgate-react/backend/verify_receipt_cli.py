"""verify_receipt_cli.py - check a non-access receipt on your own, without trusting the monitor's API.

    python verify_receipt_cli.py receipt.json audit.db [--pubkey BASE64_PUBLIC_KEY]

Checks the Ed25519 signature, the whole hash chain, the audit head, and recomputes every claim from the log.
Pass --pubkey (obtained out of band) so a forger cannot supply their own key inside the receipt.
Exit code 0 = valid, 1 = invalid.
"""
from __future__ import annotations

import argparse
import json
import sys

from audit import AuditLog, verify_receipt


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("receipt")
    p.add_argument("audit_db")
    p.add_argument("--pubkey", default=None)
    a = p.parse_args(argv)
    with open(a.receipt) as f:
        receipt = json.load(f)
    ok, problems = verify_receipt(receipt, AuditLog(a.audit_db), a.pubkey)
    print("VALID" if ok else "INVALID")
    print(receipt["claims"].get("statement", ""))
    for x in problems:
        print(" -", x)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
