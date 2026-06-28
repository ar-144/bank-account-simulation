#!/usr/bin/env python3
"""
BankSim v2 — Enhanced Bank Account Simulation
New features:
  • Account PIN (4-digit, required for withdrawals/transfers)
  • Passbook (printable paginated ledger per account)
  • Debit & Credit Card management (issue, freeze, unfreeze)
  • Savings Schemes (RD / FD with auto-interest)
  • Persistent user profile (full name, phone, email, address)
  • Data survives logout/login (SQLite)

Run: python3 bank_simulation_v2.py
Then open: http://localhost:8080
"""

import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, date
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

DB_FILE = "banksim_v2.db"

# ─── Database ─────────────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name     TEXT DEFAULT '',
            phone         TEXT DEFAULT '',
            email         TEXT DEFAULT '',
            address       TEXT DEFAULT '',
            created_at    TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions_auth (
            token      TEXT PRIMARY KEY,
            user_id    INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS accounts (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER NOT NULL,
            name       TEXT NOT NULL,
            type       TEXT NOT NULL,
            balance    REAL NOT NULL DEFAULT 0,
            pin_hash   TEXT DEFAULT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id   INTEGER NOT NULL,
            user_id      INTEGER NOT NULL,
            type         TEXT NOT NULL,
            amount       REAL NOT NULL,
            description  TEXT,
            balance_after REAL NOT NULL,
            created_at   TEXT NOT NULL,
            FOREIGN KEY(account_id) REFERENCES accounts(id),
            FOREIGN KEY(user_id)    REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS cards (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id  INTEGER NOT NULL,
            user_id     INTEGER NOT NULL,
            card_type   TEXT NOT NULL,
            card_number TEXT NOT NULL,
            expiry      TEXT NOT NULL,
            cvv_hash    TEXT NOT NULL,
            status      TEXT NOT NULL DEFAULT 'active',
            credit_limit REAL DEFAULT 0,
            credit_used  REAL DEFAULT 0,
            delivery_address TEXT DEFAULT '',
            card_pin_hash TEXT DEFAULT NULL,
            issued_at   TEXT NOT NULL,
            FOREIGN KEY(account_id) REFERENCES accounts(id),
            FOREIGN KEY(user_id)    REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS savings_schemes (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id    INTEGER NOT NULL,
            user_id       INTEGER NOT NULL,
            scheme_type   TEXT NOT NULL,
            principal     REAL NOT NULL,
            rate          REAL NOT NULL,
            tenure_months INTEGER NOT NULL,
            start_date    TEXT NOT NULL,
            maturity_date TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'active',
            matured_amount REAL DEFAULT 0,
            created_at    TEXT NOT NULL,
            FOREIGN KEY(account_id) REFERENCES accounts(id),
            FOREIGN KEY(user_id)    REFERENCES users(id)
        );
    """)
    conn.commit()
    # Migrations — add columns to existing DBs if they don't exist yet
    try:
        conn.execute("ALTER TABLE cards ADD COLUMN delivery_address TEXT DEFAULT ''")
        conn.commit()
    except Exception:
        pass  # Column already exists
    try:
        conn.execute("ALTER TABLE cards ADD COLUMN card_pin_hash TEXT DEFAULT NULL")
        conn.commit()
    except Exception:
        pass  # Column already exists
    conn.close()

def hash_str(s):
    return hashlib.sha256(s.encode()).hexdigest()

def create_user(username, password):
    conn = get_db()
    try:
        now = datetime.now().isoformat()
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?,?,?)",
            (username.strip(), hash_str(password), now)
        )
        conn.commit()
        user = conn.execute("SELECT * FROM users WHERE username=?", (username.strip(),)).fetchone()
        conn.close()
        return dict(user)
    except sqlite3.IntegrityError:
        conn.close()
        return None

def verify_user(username, password):
    conn = get_db()
    user = conn.execute(
        "SELECT * FROM users WHERE username=? AND password_hash=?",
        (username.strip(), hash_str(password))
    ).fetchone()
    conn.close()
    return dict(user) if user else None

def create_auth_token(user_id):
    token = secrets.token_hex(32)
    conn = get_db()
    conn.execute(
        "INSERT INTO sessions_auth (token, user_id, created_at) VALUES (?,?,?)",
        (token, user_id, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()
    return token

def get_user_from_token(token):
    if not token:
        return None
    conn = get_db()
    row = conn.execute(
        "SELECT u.* FROM users u JOIN sessions_auth sa ON u.id=sa.user_id WHERE sa.token=?",
        (token,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None

def delete_auth_token(token):
    conn = get_db()
    conn.execute("DELETE FROM sessions_auth WHERE token=?", (token,))
    conn.commit()
    conn.close()

def get_token_from_headers(headers):
    for part in headers.get("Cookie", "").split(";"):
        part = part.strip()
        if part.startswith("auth_token="):
            return part[len("auth_token="):]
    return None

# ─── User Profile ─────────────────────────────────────────────────────────────

def update_profile(user_id, data):
    conn = get_db()
    conn.execute(
        "UPDATE users SET full_name=?, phone=?, email=?, address=? WHERE id=?",
        (data.get("full_name",""), data.get("phone",""),
         data.get("email",""), data.get("address",""), user_id)
    )
    conn.commit()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    u = dict(row)
    u.pop("password_hash", None)
    return u

def get_profile(user_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    u = dict(row)
    u.pop("password_hash", None)
    return u

# ─── Accounts ─────────────────────────────────────────────────────────────────

def get_accounts(user_id):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM accounts WHERE user_id=? ORDER BY created_at ASC", (user_id,)
    ).fetchall()
    conn.close()
    accs = []
    for r in rows:
        d = dict(r)
        d["has_pin"] = bool(d.get("pin_hash"))
        d.pop("pin_hash", None)
        accs.append(d)
    return accs

def create_account(data, user_id):
    conn = get_db()
    now = datetime.now().isoformat()
    initial = float(data.get("initial_balance", 0))
    pin = data.get("pin", "").strip()
    pin_hash = hash_str(pin) if (pin and len(pin) == 4 and pin.isdigit()) else None
    cur = conn.execute(
        "INSERT INTO accounts (user_id, name, type, balance, pin_hash, created_at) VALUES (?,?,?,?,?,?)",
        (user_id, data["name"], data["type"], initial, pin_hash, now)
    )
    acc_id = cur.lastrowid
    if initial > 0:
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (acc_id, user_id, "deposit", initial, "Initial deposit", initial, now)
        )
    conn.commit()
    row = conn.execute("SELECT * FROM accounts WHERE id=?", (acc_id,)).fetchone()
    conn.close()
    d = dict(row)
    d["has_pin"] = bool(d.get("pin_hash"))
    d.pop("pin_hash", None)
    return d

def set_account_pin(account_id, user_id, new_pin):
    if not (new_pin and len(new_pin) == 4 and new_pin.isdigit()):
        return {"error": "PIN must be exactly 4 digits"}
    conn = get_db()
    acc = conn.execute("SELECT * FROM accounts WHERE id=? AND user_id=?", (account_id, user_id)).fetchone()
    if not acc:
        conn.close()
        return {"error": "Account not found"}
    conn.execute("UPDATE accounts SET pin_hash=? WHERE id=?", (hash_str(new_pin), account_id))
    conn.commit()
    conn.close()
    return {"success": True}

def verify_account_pin(account_id, user_id, pin, conn=None):
    """Returns True if PIN matches or account has no PIN set."""
    close = False
    if conn is None:
        conn = get_db()
        close = True
    acc = conn.execute("SELECT pin_hash FROM accounts WHERE id=? AND user_id=?", (account_id, user_id)).fetchone()
    if close:
        conn.close()
    if not acc:
        return False
    if not acc["pin_hash"]:
        return True   # no PIN set → allowed
    return acc["pin_hash"] == hash_str(pin or "")

def delete_account(account_id, user_id):
    conn = get_db()
    # remove linked cards & schemes first
    conn.execute("DELETE FROM cards WHERE account_id=? AND user_id=?", (account_id, user_id))
    conn.execute("DELETE FROM savings_schemes WHERE account_id=? AND user_id=?", (account_id, user_id))
    conn.execute("DELETE FROM transactions WHERE account_id=? AND user_id=?", (account_id, user_id))
    conn.execute("DELETE FROM accounts WHERE id=? AND user_id=?", (account_id, user_id))
    conn.commit()
    conn.close()
    return {"success": True}

# ─── Transactions ─────────────────────────────────────────────────────────────

def do_transaction(data, user_id):
    conn = get_db()
    acc_id   = int(data["account_id"])
    txn_type = data["type"]
    amount   = float(data["amount"])
    desc     = data.get("description", "").strip()
    pin      = data.get("pin", "")
    now      = datetime.now().isoformat()

    acc = conn.execute(
        "SELECT * FROM accounts WHERE id=? AND user_id=?", (acc_id, user_id)
    ).fetchone()
    if not acc:
        conn.close(); return {"error": "Account not found"}
    if amount <= 0:
        conn.close(); return {"error": "Amount must be greater than zero"}

    # PIN check for withdraw/transfer
    if txn_type in ("withdraw", "transfer"):
        if acc["pin_hash"] and acc["pin_hash"] != hash_str(pin):
            conn.close(); return {"error": "Incorrect PIN"}

    balance = acc["balance"]

    if txn_type == "deposit":
        new_balance = balance + amount
        conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_balance, acc_id))
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (acc_id, user_id, "deposit", amount, desc or "Deposit", new_balance, now)
        )

    elif txn_type == "withdraw":
        if amount > balance:
            conn.close(); return {"error": "Insufficient funds"}
        new_balance = balance - amount
        conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_balance, acc_id))
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (acc_id, user_id, "withdraw", amount, desc or "Withdrawal", new_balance, now)
        )

    elif txn_type == "transfer":
        to_id = int(data.get("to_account_id", 0))
        if to_id == acc_id:
            conn.close(); return {"error": "Cannot transfer to the same account"}
        to_acc = conn.execute(
            "SELECT * FROM accounts WHERE id=? AND user_id=?", (to_id, user_id)
        ).fetchone()
        if not to_acc:
            conn.close(); return {"error": "Destination account not found"}
        if amount > balance:
            conn.close(); return {"error": "Insufficient funds"}
        new_balance    = balance - amount
        new_to_balance = to_acc["balance"] + amount
        conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_balance, acc_id))
        conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_to_balance, to_id))
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (acc_id, user_id, "transfer_out", amount, desc or f"Transfer to {to_acc['name']}", new_balance, now)
        )
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (to_id, user_id, "transfer_in", amount, desc or f"Transfer from {acc['name']}", new_to_balance, now)
        )

    # Credit card spend
    elif txn_type == "card_spend":
        card_id = int(data.get("card_id", 0))
        card = conn.execute(
            "SELECT * FROM cards WHERE id=? AND account_id=? AND user_id=?", (card_id, acc_id, user_id)
        ).fetchone()
        if not card:
            conn.close(); return {"error": "Card not found"}
        if card["status"] != "active":
            conn.close(); return {"error": "Card is frozen/inactive"}
        if card["card_type"] == "credit":
            available = card["credit_limit"] - card["credit_used"]
            if amount > available:
                conn.close(); return {"error": "Credit limit exceeded"}
            conn.execute("UPDATE cards SET credit_used=credit_used+? WHERE id=?", (amount, card_id))
            new_balance = balance
        else:  # debit
            if amount > balance:
                conn.close(); return {"error": "Insufficient funds"}
            new_balance = balance - amount
            conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_balance, acc_id))
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (acc_id, user_id, "card_spend", amount,
             desc or f"Card payment ({card['card_type'].title()})", new_balance, now)
        )
    else:
        conn.close(); return {"error": "Unknown transaction type"}

    conn.commit()
    updated = conn.execute("SELECT * FROM accounts WHERE id=?", (acc_id,)).fetchone()
    conn.close()
    return {"success": True, "account": dict(updated)}

def get_transactions(user_id, account_id=None, limit=200):
    conn = get_db()
    if account_id:
        rows = conn.execute(
            "SELECT t.*, a.name as account_name FROM transactions t JOIN accounts a ON t.account_id=a.id "
            "WHERE t.account_id=? AND t.user_id=? ORDER BY t.created_at DESC LIMIT ?",
            (int(account_id), user_id, limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT t.*, a.name as account_name FROM transactions t JOIN accounts a ON t.account_id=a.id "
            "WHERE t.user_id=? ORDER BY t.created_at DESC LIMIT ?",
            (user_id, limit)
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def get_summary(user_id):
    conn = get_db()
    accs = conn.execute("SELECT * FROM accounts WHERE user_id=?", (user_id,)).fetchall()
    total_balance = sum(a["balance"] for a in accs)
    total_accounts = len(accs)
    total_txns = conn.execute(
        "SELECT COUNT(*) FROM transactions WHERE user_id=?", (user_id,)
    ).fetchone()[0]
    total_deposited = conn.execute(
        "SELECT COALESCE(SUM(amount),0) FROM transactions WHERE user_id=? AND type='deposit'", (user_id,)
    ).fetchone()[0]
    total_withdrawn = conn.execute(
        "SELECT COALESCE(SUM(amount),0) FROM transactions WHERE user_id=? AND type='withdraw'", (user_id,)
    ).fetchone()[0]
    recent = conn.execute(
        "SELECT t.*, a.name as account_name FROM transactions t JOIN accounts a ON t.account_id=a.id "
        "WHERE t.user_id=? ORDER BY t.created_at DESC LIMIT 5", (user_id,)
    ).fetchall()
    conn.close()
    return {
        "total_balance": total_balance,
        "total_accounts": total_accounts,
        "total_transactions": total_txns,
        "total_deposited": total_deposited,
        "total_withdrawn": total_withdrawn,
        "recent_transactions": [dict(r) for r in recent],
    }

# ─── Cards ────────────────────────────────────────────────────────────────────

def _gen_card_number():
    groups = [secrets.randbelow(9000)+1000 for _ in range(4)]
    return "-".join(str(g) for g in groups)

def issue_card(account_id, user_id, card_type, credit_limit=0, delivery_address=""):
    conn = get_db()
    acc = conn.execute("SELECT * FROM accounts WHERE id=? AND user_id=?", (account_id, user_id)).fetchone()
    if not acc:
        conn.close(); return {"error": "Account not found"}
    # limit 2 cards per account
    count = conn.execute("SELECT COUNT(*) FROM cards WHERE account_id=? AND user_id=?", (account_id, user_id)).fetchone()[0]
    if count >= 2:
        conn.close(); return {"error": "Maximum 2 cards per account"}
    now = datetime.now()
    exp_year = now.year + 4
    expiry = f"{now.month:02d}/{exp_year % 100:02d}"
    cvv = str(secrets.randbelow(900) + 100)
    card_number = _gen_card_number()
    now_iso = now.isoformat()
    cur = conn.execute(
        "INSERT INTO cards (account_id, user_id, card_type, card_number, expiry, cvv_hash, status, credit_limit, delivery_address, issued_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (account_id, user_id, card_type, card_number, expiry,
         hash_str(cvv), "active", float(credit_limit) if card_type=="credit" else 0,
         delivery_address, now_iso)
    )
    card_id = cur.lastrowid
    conn.commit()
    row = conn.execute("SELECT * FROM cards WHERE id=?", (card_id,)).fetchone()
    conn.close()
    d = dict(row)
    d["cvv"] = cvv   # show once
    d.pop("cvv_hash", None)
    return d

def get_cards(user_id, account_id=None):
    conn = get_db()
    if account_id:
        rows = conn.execute(
            "SELECT c.*, a.name as account_name FROM cards c JOIN accounts a ON c.account_id=a.id "
            "WHERE c.user_id=? AND c.account_id=?", (user_id, int(account_id))
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT c.*, a.name as account_name FROM cards c JOIN accounts a ON c.account_id=a.id "
            "WHERE c.user_id=? ORDER BY c.issued_at DESC", (user_id,)
        ).fetchall()
    conn.close()
    result = []
    for r in rows:
        d = dict(r)
        d.pop("cvv_hash", None)
        d["has_card_pin"] = bool(d.pop("card_pin_hash", None))
        result.append(d)
    return result

def toggle_card(card_id, user_id, action):
    conn = get_db()
    card = conn.execute("SELECT * FROM cards WHERE id=? AND user_id=?", (card_id, user_id)).fetchone()
    if not card:
        conn.close(); return {"error": "Card not found"}
    new_status = "frozen" if action == "freeze" else "active"
    conn.execute("UPDATE cards SET status=? WHERE id=?", (new_status, card_id))
    conn.commit()
    conn.close()
    return {"success": True, "status": new_status}

def set_card_pin(card_id, user_id, new_pin):
    if not (new_pin and len(new_pin) == 4 and new_pin.isdigit()):
        return {"error": "Card PIN must be exactly 4 digits"}
    conn = get_db()
    card = conn.execute("SELECT * FROM cards WHERE id=? AND user_id=?", (card_id, user_id)).fetchone()
    if not card:
        conn.close(); return {"error": "Card not found"}
    conn.execute("UPDATE cards SET card_pin_hash=? WHERE id=?", (hash_str(new_pin), card_id))
    conn.commit()
    conn.close()
    return {"success": True}

def delete_card(card_id, user_id):
    conn = get_db()
    conn.execute("DELETE FROM cards WHERE id=? AND user_id=?", (card_id, user_id))
    conn.commit()
    conn.close()
    return {"success": True}

def repay_credit(card_id, user_id, amount):
    conn = get_db()
    card = conn.execute("SELECT * FROM cards WHERE id=? AND user_id=? AND card_type='credit'", (card_id, user_id)).fetchone()
    if not card:
        conn.close(); return {"error": "Credit card not found"}
    amount = float(amount)
    repay = min(amount, card["credit_used"])
    conn.execute("UPDATE cards SET credit_used=credit_used-? WHERE id=?", (repay, card_id))
    # debit linked account
    acc = conn.execute("SELECT * FROM accounts WHERE id=?", (card["account_id"],)).fetchone()
    if acc and acc["balance"] >= repay:
        new_bal = acc["balance"] - repay
        conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_bal, card["account_id"]))
        conn.execute(
            "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
            (card["account_id"], user_id, "withdraw", repay, "Credit card repayment",
             new_bal, datetime.now().isoformat())
        )
        conn.commit()
        conn.close()
        return {"success": True, "repaid": repay}
    conn.close()
    return {"error": "Insufficient balance to repay"}

# ─── Savings Schemes ──────────────────────────────────────────────────────────

SCHEME_RATES = {"RD": 6.5, "FD": 7.0}   # annual %

def create_scheme(account_id, user_id, scheme_type, principal, tenure_months):
    conn = get_db()
    acc = conn.execute("SELECT * FROM accounts WHERE id=? AND user_id=?", (account_id, user_id)).fetchone()
    if not acc:
        conn.close(); return {"error": "Account not found"}
    principal = float(principal)
    tenure_months = int(tenure_months)
    if principal <= 0 or tenure_months <= 0:
        conn.close(); return {"error": "Invalid principal or tenure"}
    if acc["balance"] < principal:
        conn.close(); return {"error": "Insufficient balance"}
    rate = SCHEME_RATES.get(scheme_type, 6.5)
    # Compound interest formula
    matured_amount = round(principal * (1 + rate / 100 / 12) ** tenure_months, 2)
    now = datetime.now()
    from dateutil.relativedelta import relativedelta
    try:
        from dateutil.relativedelta import relativedelta
        maturity = (now + relativedelta(months=tenure_months)).date().isoformat()
    except ImportError:
        # fallback: approximate
        mat_month = now.month + tenure_months
        mat_year = now.year + mat_month // 12
        mat_month = mat_month % 12 or 12
        maturity = f"{mat_year}-{mat_month:02d}-{now.day:02d}"

    # Deduct from account
    new_bal = acc["balance"] - principal
    conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_bal, account_id))
    conn.execute(
        "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
        (account_id, user_id, "withdraw", principal,
         f"{scheme_type} scheme enrollment", new_bal, now.isoformat())
    )
    cur = conn.execute(
        "INSERT INTO savings_schemes (account_id, user_id, scheme_type, principal, rate, tenure_months, "
        "start_date, maturity_date, status, matured_amount, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (account_id, user_id, scheme_type, principal, rate, tenure_months,
         now.date().isoformat(), maturity, "active", matured_amount, now.isoformat())
    )
    scheme_id = cur.lastrowid
    conn.commit()
    row = conn.execute("SELECT * FROM savings_schemes WHERE id=?", (scheme_id,)).fetchone()
    conn.close()
    return dict(row)

def get_schemes(user_id, account_id=None):
    conn = get_db()
    if account_id:
        rows = conn.execute(
            "SELECT s.*, a.name as account_name FROM savings_schemes s JOIN accounts a ON s.account_id=a.id "
            "WHERE s.user_id=? AND s.account_id=? ORDER BY s.created_at DESC", (user_id, int(account_id))
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT s.*, a.name as account_name FROM savings_schemes s JOIN accounts a ON s.account_id=a.id "
            "WHERE s.user_id=? ORDER BY s.created_at DESC", (user_id,)
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def redeem_scheme(scheme_id, user_id):
    conn = get_db()
    scheme = conn.execute(
        "SELECT * FROM savings_schemes WHERE id=? AND user_id=? AND status='active'", (scheme_id, user_id)
    ).fetchone()
    if not scheme:
        conn.close(); return {"error": "Scheme not found or already redeemed"}
    today = date.today().isoformat()
    if today < scheme["maturity_date"]:
        conn.close(); return {"error": f"Scheme matures on {scheme['maturity_date']}. Early withdrawal not allowed."}
    # Credit matured amount back
    acc = conn.execute("SELECT * FROM accounts WHERE id=?", (scheme["account_id"],)).fetchone()
    new_bal = acc["balance"] + scheme["matured_amount"]
    conn.execute("UPDATE accounts SET balance=? WHERE id=?", (new_bal, scheme["account_id"]))
    conn.execute("UPDATE savings_schemes SET status='matured' WHERE id=?", (scheme_id,))
    conn.execute(
        "INSERT INTO transactions (account_id, user_id, type, amount, description, balance_after, created_at) VALUES (?,?,?,?,?,?,?)",
        (scheme["account_id"], user_id, "deposit", scheme["matured_amount"],
         f"{scheme['scheme_type']} maturity credit", new_bal, datetime.now().isoformat())
    )
    conn.commit()
    conn.close()
    return {"success": True, "credited": scheme["matured_amount"]}

# ─── Passbook ─────────────────────────────────────────────────────────────────

def get_passbook(account_id, user_id, page=1, per_page=20):
    conn = get_db()
    acc = conn.execute("SELECT * FROM accounts WHERE id=? AND user_id=?", (account_id, user_id)).fetchone()
    if not acc:
        conn.close(); return {"error": "Account not found"}
    total = conn.execute(
        "SELECT COUNT(*) FROM transactions WHERE account_id=? AND user_id=?", (account_id, user_id)
    ).fetchone()[0]
    offset = (page - 1) * per_page
    rows = conn.execute(
        "SELECT * FROM transactions WHERE account_id=? AND user_id=? ORDER BY created_at ASC LIMIT ? OFFSET ?",
        (account_id, user_id, per_page, offset)
    ).fetchall()
    user = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()
    return {
        "account": dict(acc),
        "user": {"full_name": user["full_name"], "username": user["username"]},
        "transactions": [dict(r) for r in rows],
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": max(1, (total + per_page - 1) // per_page),
    }

# ─── HTML ─────────────────────────────────────────────────────────────────────

HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Rupee Bank</title>
<link href="https://fonts.googleapis.com/css2?family=DM+Mono:ital,wght@0,300;0,400;0,500;1,300&family=Syne:wght@400;600;700;800&display=swap" rel="stylesheet">
<style>
:root {
  --bg:#0a0e14; --surface:#111822; --surface2:#1a2535; --border:#1e2d42;
  --accent:#00e5ff; --accent2:#7c3aed; --accent3:#f59e0b;
  --text:#e2e8f0; --muted:#64748b; --green:#10b981; --red:#ef4444;
  --radius:12px; --grid-color:rgba(0,229,255,.03);
}
:root[data-theme="light"] {
  --bg:#f0f4f8; --surface:#ffffff; --surface2:#e8eef5; --border:#c8d5e3;
  --accent:#0077cc; --accent2:#6d28d9; --accent3:#d97706;
  --text:#1a202c; --muted:#64748b; --green:#059669; --red:#dc2626;
  --grid-color:rgba(0,119,204,.04);
}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--text);font-family:'DM Mono',monospace;min-height:100vh;overflow-x:hidden;transition:background .3s,color .3s;}
body::before{content:'';position:fixed;inset:0;background-image:linear-gradient(var(--grid-color) 1px,transparent 1px),linear-gradient(90deg,var(--grid-color) 1px,transparent 1px);background-size:40px 40px;pointer-events:none;z-index:0;}

/* ── Auth ── */
.auth-wrap{position:fixed;inset:0;z-index:50;display:flex;align-items:center;justify-content:center;background:var(--bg);}
.auth-card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:40px 36px;width:100%;max-width:420px;position:relative;z-index:1;}
.auth-logo{display:flex;align-items:center;gap:12px;margin-bottom:28px;}
.auth-logo-icon{width:44px;height:44px;background:linear-gradient(135deg,var(--accent2),var(--accent));border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:22px;}
.auth-title{font-family:'Syne',sans-serif;font-weight:800;font-size:22px;}
.auth-title span{color:var(--accent);}
.auth-tabs{display:flex;gap:0;margin-bottom:24px;border-bottom:1px solid var(--border);}
.auth-tab{flex:1;padding:10px;text-align:center;font-size:12px;cursor:pointer;border:none;background:none;color:var(--muted);font-family:'DM Mono',monospace;border-bottom:2px solid transparent;margin-bottom:-1px;transition:all .2s;}
.auth-tab.active{color:var(--accent);border-bottom-color:var(--accent);}
.auth-form{display:flex;flex-direction:column;gap:14px;}
.auth-form input{background:var(--surface2);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:'DM Mono',monospace;font-size:13px;padding:11px 14px;outline:none;transition:border-color .2s;width:100%;}
.auth-form input:focus{border-color:var(--accent);}
.auth-remember{display:flex;align-items:center;gap:8px;font-size:12px;color:var(--muted);cursor:pointer;}
.auth-remember input[type=checkbox]{width:auto;cursor:pointer;accent-color:var(--accent);}
.auth-error{font-size:12px;color:var(--red);min-height:16px;}
.auth-btn{background:var(--accent);color:#000;border:none;border-radius:8px;padding:12px;font-family:'DM Mono',monospace;font-size:13px;font-weight:500;cursor:pointer;transition:all .2s;margin-top:4px;}
.auth-btn:hover{opacity:.85;transform:translateY(-1px);}

/* ── Layout ── */
.app{position:relative;z-index:1;max-width:1280px;margin:0 auto;padding:24px 20px;}
header{display:flex;align-items:center;justify-content:space-between;margin-bottom:32px;padding-bottom:20px;border-bottom:1px solid var(--border);}
.logo{display:flex;align-items:center;gap:12px;}
.logo-icon{width:40px;height:40px;background:linear-gradient(135deg,var(--accent2),var(--accent));border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:20px;}
h1{font-family:'Syne',sans-serif;font-weight:800;font-size:22px;}
h1 span{color:var(--accent);}
.tagline{font-size:10px;color:var(--muted);margin-top:2px;}
.header-right{display:flex;align-items:center;gap:12px;flex-wrap:wrap;}
.user-badge{font-size:12px;color:var(--muted);display:flex;align-items:center;gap:6px;}
.theme-btn{background:none;border:1px solid var(--border);border-radius:6px;padding:6px 10px;cursor:pointer;font-size:14px;}
.logout-btn{background:none;border:1px solid var(--border);color:var(--muted);border-radius:6px;padding:4px 10px;font-size:11px;font-family:'DM Mono',monospace;cursor:pointer;transition:all .2s;}
.logout-btn:hover{border-color:var(--red);color:var(--red);}

/* ── Tabs ── */
.tabs{display:flex;gap:4px;background:var(--surface);border-radius:var(--radius);padding:4px;border:1px solid var(--border);overflow-x:auto;}
.tab{padding:8px 14px;border-radius:8px;border:none;background:none;color:var(--muted);font-family:'DM Mono',monospace;font-size:11px;cursor:pointer;transition:all .2s;white-space:nowrap;}
.tab.active{background:var(--accent);color:#000;font-weight:500;}
.tab:hover:not(.active){color:var(--text);background:var(--surface2);}

/* ── Panels ── */
.panel{display:none;animation:fadeIn .3s ease;}
.panel.active{display:block;}
@keyframes fadeIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}

/* ── Stats ── */
.stats-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:16px;margin-bottom:28px;}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px;position:relative;overflow:hidden;transition:border-color .2s,transform .2s;}
.stat-card:hover{border-color:var(--accent);transform:translateY(-2px);}
.stat-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:10px;}
.stat-value{font-family:'Syne',sans-serif;font-size:26px;font-weight:800;}
.stat-icon{position:absolute;right:16px;top:16px;font-size:22px;opacity:.3;}

/* ── Forms ── */
.form-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:28px;margin-bottom:20px;}
.form-title{font-family:'Syne',sans-serif;font-weight:700;font-size:16px;margin-bottom:22px;}
.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;}
.form-group{display:flex;flex-direction:column;gap:6px;}
.form-group.full{grid-column:1/-1;}
label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;}
input,select,textarea{background:var(--surface2);border:1px solid var(--border);border-radius:8px;color:var(--text);font-family:'DM Mono',monospace;font-size:13px;padding:10px 14px;outline:none;transition:border-color .2s;width:100%;}
input:focus,select:focus,textarea:focus{border-color:var(--accent);}
select option{background:var(--surface2);color:var(--text);}
textarea{resize:vertical;min-height:70px;}
.btn{padding:10px 22px;border-radius:8px;border:none;cursor:pointer;font-family:'DM Mono',monospace;font-size:12px;font-weight:500;transition:all .2s;display:inline-flex;align-items:center;gap:8px;}
.btn-primary{background:var(--accent);color:#000;}
.btn-primary:hover{opacity:.85;transform:translateY(-1px);}
.btn-danger{background:transparent;border:1px solid var(--red);color:var(--red);padding:6px 12px;font-size:11px;}
.btn-danger:hover{background:var(--red);color:#fff;}
.btn-warn{background:transparent;border:1px solid var(--accent3);color:var(--accent3);padding:6px 12px;font-size:11px;}
.btn-warn:hover{background:var(--accent3);color:#000;}
.btn-ghost{background:transparent;border:1px solid var(--border);color:var(--muted);padding:6px 12px;font-size:11px;}
.btn-ghost:hover{border-color:var(--accent);color:var(--accent);}
.form-actions{margin-top:20px;display:flex;gap:12px;flex-wrap:wrap;}

/* ── Toast ── */
.toast{position:fixed;bottom:28px;right:28px;background:var(--green);color:#fff;padding:12px 20px;border-radius:8px;font-size:13px;opacity:0;transform:translateY(10px);transition:all .3s;pointer-events:none;z-index:999;max-width:340px;}
.toast.show{opacity:1;transform:none;}

/* ── Account Cards ── */
.accounts-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:16px;margin-bottom:28px;}
.account-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:22px;position:relative;overflow:hidden;transition:border-color .2s,transform .2s;}
.account-card:hover{border-color:var(--accent);transform:translateY(-2px);}
.acc-type-badge{display:inline-block;padding:3px 10px;border-radius:6px;font-size:10px;text-transform:uppercase;letter-spacing:.8px;margin-bottom:12px;background:var(--surface2);border:1px solid var(--border);color:var(--accent);}
.acc-name{font-family:'Syne',sans-serif;font-weight:700;font-size:16px;margin-bottom:8px;}
.acc-balance{font-family:'Syne',sans-serif;font-size:28px;font-weight:800;color:var(--accent);margin-bottom:4px;}
.acc-sub{font-size:11px;color:var(--muted);}
.acc-pin-badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;margin-left:6px;background:rgba(16,185,129,.15);color:var(--green);border:1px solid rgba(16,185,129,.3);}
.acc-actions{margin-top:14px;display:flex;gap:6px;flex-wrap:wrap;position:relative;z-index:1;}

/* ── Txn List ── */
.txn-list{display:flex;flex-direction:column;gap:8px;}
.txn-item{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:14px 18px;display:flex;align-items:center;gap:14px;}
.txn-icon{width:36px;height:36px;border-radius:9px;display:flex;align-items:center;justify-content:center;font-size:15px;flex-shrink:0;}
.txn-icon.deposit{background:rgba(16,185,129,.15);}
.txn-icon.withdraw{background:rgba(239,68,68,.15);}
.txn-icon.transfer_out{background:rgba(245,158,11,.15);}
.txn-icon.transfer_in{background:rgba(124,58,237,.15);}
.txn-icon.card_spend{background:rgba(0,229,255,.15);}
.txn-info{flex:1;}
.txn-desc{font-size:13px;font-weight:500;margin-bottom:3px;}
.txn-meta{font-size:11px;color:var(--muted);}
.txn-amount{font-family:'Syne',sans-serif;font-size:16px;font-weight:700;white-space:nowrap;}
.txn-amount.credit{color:var(--green);}
.txn-amount.debit{color:var(--red);}
.txn-balance{font-size:11px;color:var(--muted);text-align:right;margin-top:2px;}

/* ── Section header ── */
.section-header{display:flex;align-items:center;justify-content:space-between;margin-bottom:16px;flex-wrap:wrap;gap:10px;}
.section-title{font-family:'Syne',sans-serif;font-weight:700;font-size:16px;}
.empty-state{text-align:center;padding:60px 20px;color:var(--muted);}
.empty-icon{font-size:40px;margin-bottom:12px;}
.empty-text{font-size:13px;}

/* ── Cards ── */
.cards-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:16px;margin-bottom:20px;}
.card-chip{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:22px;position:relative;overflow:hidden;}
.card-chip.credit-card{background:linear-gradient(135deg,#1a1464,#6d28d9);}
.card-chip.debit-card{background:linear-gradient(135deg,#064e3b,#10b981);}
.card-chip.frozen{filter:grayscale(.7);opacity:.8;}
.card-type-label{font-size:10px;text-transform:uppercase;letter-spacing:2px;color:rgba(255,255,255,.6);margin-bottom:16px;}
.card-number{font-family:'DM Mono',monospace;font-size:15px;letter-spacing:3px;color:#fff;margin-bottom:20px;}
.card-row{display:flex;justify-content:space-between;align-items:flex-end;}
.card-holder{font-size:11px;color:rgba(255,255,255,.7);}
.card-expiry{font-size:11px;color:rgba(255,255,255,.7);}
.card-status-badge{position:absolute;top:14px;right:14px;padding:3px 8px;border-radius:4px;font-size:10px;background:rgba(255,255,255,.2);color:#fff;}
.card-status-badge.frozen{background:rgba(239,68,68,.3);}
.card-actions{margin-top:14px;display:flex;gap:6px;flex-wrap:wrap;}
.credit-info{margin-top:10px;font-size:11px;color:rgba(255,255,255,.7);}
.credit-bar{height:4px;border-radius:2px;background:rgba(255,255,255,.2);margin-top:4px;}
.credit-fill{height:100%;border-radius:2px;background:#fff;transition:width .5s;}

/* ── Scheme cards ── */
.schemes-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:16px;margin-bottom:20px;}
.scheme-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:22px;}
.scheme-badge{display:inline-block;padding:3px 10px;border-radius:6px;font-size:10px;text-transform:uppercase;letter-spacing:.8px;margin-bottom:12px;}
.scheme-badge.RD{background:rgba(245,158,11,.15);color:var(--accent3);border:1px solid rgba(245,158,11,.3);}
.scheme-badge.FD{background:rgba(124,58,237,.15);color:#a78bfa;border:1px solid rgba(124,58,237,.3);}
.scheme-amount{font-family:'Syne',sans-serif;font-size:24px;font-weight:800;color:var(--green);margin-bottom:4px;}
.scheme-meta{font-size:11px;color:var(--muted);line-height:1.7;}
.scheme-status{display:inline-block;padding:2px 8px;border-radius:4px;font-size:10px;margin-top:8px;}
.scheme-status.active{background:rgba(16,185,129,.15);color:var(--green);}
.scheme-status.matured{background:rgba(124,58,237,.15);color:#a78bfa;}

input:disabled,select:disabled,textarea:disabled{opacity:.7;cursor:not-allowed;background:var(--surface);border-color:var(--border);}
/* ── Profile ── */
.profile-card{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:28px;}
.profile-avatar{width:64px;height:64px;border-radius:50%;background:linear-gradient(135deg,var(--accent2),var(--accent));display:flex;align-items:center;justify-content:center;font-size:28px;margin-bottom:20px;}

/* ── Passbook ── */
.passbook-wrap{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden;}
.passbook-header{padding:20px 24px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;}
.passbook-table{width:100%;border-collapse:collapse;}
.passbook-table th{padding:10px 16px;font-size:10px;text-transform:uppercase;letter-spacing:1px;color:var(--muted);text-align:left;border-bottom:1px solid var(--border);background:var(--surface2);}
.passbook-table td{padding:12px 16px;font-size:12px;border-bottom:1px solid var(--border);}
.passbook-table tr:last-child td{border-bottom:none;}
.passbook-table tr:hover td{background:var(--surface2);}
.pg-controls{padding:16px 24px;display:flex;gap:8px;align-items:center;justify-content:center;border-top:1px solid var(--border);}

/* ── Modal ── */
.modal-backdrop{position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:200;display:none;align-items:center;justify-content:center;}
.modal-backdrop.open{display:flex;}
.modal{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:32px;width:100%;max-width:420px;position:relative;}
.modal-title{font-family:'Syne',sans-serif;font-weight:700;font-size:16px;margin-bottom:20px;}
.modal-close{position:absolute;top:16px;right:16px;background:none;border:none;color:var(--muted);font-size:18px;cursor:pointer;}

/* ── PIN dots ── */
.pin-dots{display:flex;gap:12px;justify-content:center;margin:16px 0;}
.pin-dot{width:14px;height:14px;border-radius:50%;border:2px solid var(--border);transition:all .2s;}
.pin-dot.filled{background:var(--accent);border-color:var(--accent);}
.pin-input{position:absolute;opacity:0;width:1px;height:1px;}

/* ── Responsive ── */
@media(max-width:700px){
  .form-grid{grid-template-columns:1fr;}
  .tabs{overflow-x:auto;}
  header{flex-direction:column;gap:16px;align-items:flex-start;}
  .accounts-grid,.cards-grid,.schemes-grid{grid-template-columns:1fr;}
  .header-right{width:100%;justify-content:space-between;}
}
</style>
</head>
<body>

<!-- ── Auth Screen ── -->
<div class="auth-wrap" id="auth-screen">
  <div class="auth-card">
    <div class="auth-logo">
      <div class="auth-logo-icon">🏦</div>
      <div>
        <div class="auth-title">Rupee<span>Bank</span></div>
        <div style="font-size:11px;color:var(--muted);margin-top:2px;">Your Trusted Banking Partner</div>
      </div>
    </div>
    <div class="auth-tabs">
      <button class="auth-tab active" onclick="showAuthTab('login')">Sign In</button>
      <button class="auth-tab" onclick="showAuthTab('register')">Create Account</button>
    </div>
    <div id="form-login" class="auth-form">
      <input type="text" id="login-user" placeholder="Username" autocomplete="username" />
      <input type="password" id="login-pass" placeholder="Password" autocomplete="current-password"
             onkeydown="if(event.key==='Enter')doLogin()" />
      <label class="auth-remember"><input type="checkbox" id="login-remember" /> Remember me</label>
      <div class="auth-error" id="login-error"></div>
      <button class="auth-btn" onclick="doLogin()">Sign In →</button>
    </div>
    <div id="form-register" class="auth-form" style="display:none">
      <input type="text" id="reg-user" placeholder="Username" autocomplete="username" />
      <input type="text" id="reg-fullname" placeholder="Full name" />
      <input type="text" id="reg-email" placeholder="Email" />
      <input type="text" id="reg-phone" placeholder="Phone" />
      <input type="password" id="reg-pass" placeholder="Password" autocomplete="new-password" />
      <input type="password" id="reg-pass2" placeholder="Confirm password" autocomplete="new-password"
             onkeydown="if(event.key==='Enter')doRegister()" />
      <div class="auth-error" id="reg-error"></div>
      <button class="auth-btn" onclick="doRegister()">Create Account →</button>
    </div>
    <div style="margin-top:20px;text-align:center;">
      <button class="theme-btn" onclick="toggleTheme()" style="margin:auto;" id="auth-theme-btn">🌙</button>
    </div>
  </div>
</div>

<!-- ── Main App ── -->
<div class="app" id="main-app" style="display:none">
  <header>
    <div class="logo">
      <div class="logo-icon">🏦</div>
      <div>
        <h1>Rupee<span>Bank</span></h1>
        <div class="tagline">Your Trusted Banking Partner</div>
      </div>
    </div>
    <div class="header-right">
      <div class="tabs">
        <button class="tab active" onclick="switchTab('dashboard')">Dashboard</button>
        <button class="tab" onclick="switchTab('accounts')">Accounts</button>
        <button class="tab" onclick="switchTab('transact')">+ Transact</button>
        <button class="tab" onclick="switchTab('history')">History</button>
        <button class="tab" onclick="switchTab('passbook')">Passbook</button>
        <button class="tab" onclick="switchTab('cards')">Cards</button>
        <button class="tab" onclick="switchTab('schemes')">Schemes</button>
        <button class="tab" onclick="switchTab('profile')">Profile</button>
      </div>
      <div class="user-badge">👤 <strong id="current-username"></strong></div>
      <button class="theme-btn" onclick="toggleTheme()" id="main-theme-btn">🌙</button>
      <button class="logout-btn" onclick="doLogout()">logout</button>
    </div>
  </header>

  <!-- ── DASHBOARD ── -->
  <div id="tab-dashboard" class="panel active">
    <div class="stats-grid">
      <div class="stat-card"><div class="stat-icon">💰</div><div class="stat-label">Total Balance</div><div class="stat-value" id="stat-balance">$0</div></div>
      <div class="stat-card"><div class="stat-icon">🏦</div><div class="stat-label">Accounts</div><div class="stat-value" id="stat-accounts">0</div></div>
      <div class="stat-card"><div class="stat-icon">📥</div><div class="stat-label">Total Deposited</div><div class="stat-value" id="stat-deposited">$0</div></div>
      <div class="stat-card"><div class="stat-icon">📤</div><div class="stat-label">Total Withdrawn</div><div class="stat-value" id="stat-withdrawn">$0</div></div>
      <div class="stat-card"><div class="stat-icon">🔄</div><div class="stat-label">Transactions</div><div class="stat-value" id="stat-txns">0</div></div>
    </div>
    <div style="font-family:'Syne',sans-serif;font-weight:700;font-size:16px;margin-bottom:14px;">Recent Transactions</div>
    <div id="recent-txns" class="txn-list"></div>
  </div>

  <!-- ── ACCOUNTS ── -->
  <div id="tab-accounts" class="panel">
    <div class="section-header">
      <div class="section-title">Your Accounts</div>
      <button class="btn btn-primary" onclick="switchTab('new-account')" style="padding:8px 16px;font-size:11px;">+ New Account</button>
    </div>
    <div id="accounts-grid" class="accounts-grid"></div>
    <div id="tab-new-account" class="panel">
      <div class="form-card">
        <div class="form-title">Open New Account</div>
        <div class="form-grid">
          <div class="form-group"><label>Account Name</label><input type="text" id="acc-name" placeholder="e.g. Main Savings" /></div>
          <div class="form-group"><label>Account Type</label>
            <select id="acc-type">
              <option value="savings">Savings</option>
              <option value="checking">Checking</option>
              <option value="investment">Investment</option>
              <option value="emergency">Emergency Fund</option>
              <option value="other">Other</option>
            </select>
          </div>
          <div class="form-group"><label>Initial Deposit (₹)</label><input type="number" id="acc-initial" min="0" step="0.01" placeholder="0.00" /></div>
          <div class="form-group"><label>Set 4-digit PIN <span style="color:var(--red)">*</span></label><input type="password" id="acc-pin" maxlength="4" placeholder="Required — 4 digits" inputmode="numeric" /></div>
        </div>
        <div class="form-actions">
          <button class="btn btn-primary" onclick="openAccount()">✦ Open Account</button>
          <button class="btn btn-danger" onclick="switchTab('accounts')">Cancel</button>
        </div>
      </div>
    </div>
  </div>

  <!-- ── TRANSACT ── -->
  <div id="tab-transact" class="panel">
    <div class="form-card">
      <div class="form-title">New Transaction</div>
      <div class="form-grid">
        <div class="form-group"><label>Account</label><select id="txn-account"></select></div>
        <div class="form-group"><label>Transaction Type</label>
          <select id="txn-type" onchange="onTxnTypeChange()">
            <option value="deposit">Deposit</option>
            <option value="withdraw">Withdrawal</option>
            <option value="transfer">Transfer</option>
          </select>
        </div>
        <div class="form-group" id="txn-to-group" style="display:none"><label>Transfer To</label><select id="txn-to-account"></select></div>
        <div class="form-group"><label>Amount (₹)</label><input type="number" id="txn-amount" min="0.01" step="0.01" placeholder="0.00" /></div>
        <div class="form-group" id="txn-pin-group" style="display:none"><label>Account PIN</label><input type="password" id="txn-pin" maxlength="4" placeholder="4-digit PIN" inputmode="numeric" /></div>
        <div class="form-group full"><label>Description (optional)</label><input type="text" id="txn-desc" placeholder="e.g. Monthly salary, Rent..." /></div>
      </div>
      <div class="form-actions">
        <button class="btn btn-primary" onclick="submitTransaction()">⚡ Submit Transaction</button>
      </div>
    </div>
  </div>

  <!-- ── HISTORY ── -->
  <div id="tab-history" class="panel">
    <div class="section-header">
      <div class="section-title">Transaction History</div>
      <div style="display:flex;gap:8px;">
        <select id="hist-filter-acc" onchange="loadHistory()" style="max-width:180px;font-size:12px;padding:7px 12px;"><option value="">All Accounts</option></select>
        <select id="hist-filter-type" onchange="loadHistory()" style="max-width:150px;font-size:12px;padding:7px 12px;">
          <option value="">All Types</option>
          <option value="deposit">Deposits</option>
          <option value="withdraw">Withdrawals</option>
          <option value="transfer_out">Transfers Out</option>
          <option value="transfer_in">Transfers In</option>
          <option value="card_spend">Card Spends</option>
        </select>
      </div>
    </div>
    <div id="history-list" class="txn-list"></div>
  </div>

  <!-- ── PASSBOOK ── -->
  <div id="tab-passbook" class="panel">
    <div class="section-header">
      <div class="section-title">Passbook</div>
      <div style="display:flex;gap:8px;align-items:center;">
        <select id="pb-account" onchange="loadPassbook(1)" style="font-size:12px;padding:7px 12px;"><option value="">Select account</option></select>
        <button class="btn btn-ghost" onclick="printPassbook()" style="padding:7px 14px;font-size:11px;">🖨 Print</button>
      </div>
    </div>
    <div id="passbook-content">
      <div class="empty-state"><div class="empty-icon">📒</div><div class="empty-text">Select an account to view its passbook.</div></div>
    </div>
  </div>

  <!-- ── CARDS ── -->
  <div id="tab-cards" class="panel">
    <div class="section-header">
      <div class="section-title">Cards</div>
      <button class="btn btn-primary" onclick="showIssueCardModal()" style="padding:8px 16px;font-size:11px;">+ Issue Card</button>
    </div>
    <div id="cards-grid" class="cards-grid"></div>

    <!-- Credit repayment -->
    <div id="credit-repay-section" style="display:none">
      <div class="form-card">
        <div class="form-title">Credit Card Repayment</div>
        <div class="form-grid">
          <div class="form-group"><label>Card</label><select id="repay-card"></select></div>
          <div class="form-group"><label>Amount (₹)</label><input type="number" id="repay-amount" min="1" step="0.01" placeholder="0.00" /></div>
        </div>
        <div class="form-actions"><button class="btn btn-primary" onclick="doRepayCredit()">💳 Repay</button></div>
      </div>
    </div>
  </div>

  <!-- ── SCHEMES ── -->
  <div id="tab-schemes" class="panel">
    <div class="section-header">
      <div class="section-title">Savings Schemes</div>
      <button class="btn btn-primary" onclick="showSchemeModal()" style="padding:8px 16px;font-size:11px;">+ New Scheme</button>
    </div>
    <div id="schemes-grid" class="schemes-grid"></div>
  </div>

  <!-- ── PROFILE ── -->
  <div id="tab-profile" class="panel">
    <div class="form-card profile-card">
      <div class="profile-avatar">👤</div>
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:22px;">
        <div class="form-title" style="margin-bottom:0;">My Profile</div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-ghost" id="prof-edit-btn" onclick="enableProfileEdit()" style="padding:6px 14px;font-size:11px;">✏️ Edit</button>
          <button class="btn btn-primary" id="prof-save-btn" onclick="saveProfile()" style="padding:6px 14px;font-size:11px;display:none;">💾 Save</button>
          <button class="btn btn-danger" id="prof-cancel-btn" onclick="cancelProfileEdit()" style="padding:6px 14px;font-size:11px;display:none;">✕ Cancel</button>
        </div>
      </div>
      <div class="form-grid">
        <div class="form-group full"><label>Username</label><input type="text" id="prof-username" disabled /></div>
        <div class="form-group"><label>Full Name</label><input type="text" id="prof-fullname" disabled /></div>
        <div class="form-group"><label>Phone</label><input type="text" id="prof-phone" disabled /></div>
        <div class="form-group"><label>Email</label><input type="email" id="prof-email" disabled /></div>
        <div class="form-group full"><label>Address</label><textarea id="prof-address" disabled></textarea></div>
      </div>
    </div>

    <div class="form-card" style="margin-top:20px;">
      <div class="form-title">Set / Change Account PIN</div>
      <div class="form-grid">
        <div class="form-group"><label>Account</label><select id="pin-account"></select></div>
        <div class="form-group"><label>New 4-digit PIN</label><input type="password" id="pin-new" maxlength="4" placeholder="4 digits" inputmode="numeric" /></div>
      </div>
      <div class="form-actions"><button class="btn btn-primary" onclick="setPin()">🔑 Set PIN</button></div>
    </div>
  </div>

</div><!-- /app -->

<div class="toast" id="toast"></div>

<!-- ── Modals ── -->
<div class="modal-backdrop" id="modal-issue-card">
  <div class="modal">
    <button class="modal-close" onclick="closeModal('modal-issue-card')">✕</button>
    <div class="modal-title">Issue New Card</div>
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div class="form-group"><label>Account</label><select id="card-account"></select></div>
      <div class="form-group"><label>Card Type</label>
        <select id="card-type" onchange="onCardTypeChange()">
          <option value="debit">Debit Card</option>
          <option value="credit">Credit Card</option>
        </select>
      </div>
      <div class="form-group" id="credit-limit-group" style="display:none"><label>Credit Limit (₹)</label><input type="number" id="card-credit-limit" min="1000" step="500" placeholder="50000" /></div>
      <div class="form-group"><label>Card PIN <span style="color:var(--red)">*</span></label><input type="password" id="card-pin" maxlength="4" placeholder="Set a 4-digit card PIN" inputmode="numeric" /></div>
      <div class="form-group"><label>Delivery Address <span style="color:var(--red)">*</span></label><textarea id="card-delivery-address" placeholder="Enter address to deliver the card..." style="min-height:80px;"></textarea></div>
    </div>
    <div class="form-actions"><button class="btn btn-primary" onclick="issueCard()">💳 Issue Card</button></div>
  </div>
</div>

<div class="modal-backdrop" id="modal-card-pin">
  <div class="modal">
    <button class="modal-close" onclick="closeModal('modal-card-pin')">✕</button>
    <div class="modal-title">Change Card PIN</div>
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div class="form-group"><label>New 4-digit Card PIN <span style="color:var(--red)">*</span></label><input type="password" id="change-card-pin" maxlength="4" placeholder="Enter new 4-digit PIN" inputmode="numeric" /></div>
      <div class="form-group"><label>Confirm PIN <span style="color:var(--red)">*</span></label><input type="password" id="change-card-pin-confirm" maxlength="4" placeholder="Confirm PIN" inputmode="numeric" /></div>
    </div>
    <div class="form-actions"><button class="btn btn-primary" onclick="saveCardPin()">🔐 Set PIN</button></div>
  </div>
</div>

<div class="modal-backdrop" id="modal-scheme">
  <div class="modal">
    <button class="modal-close" onclick="closeModal('modal-scheme')">✕</button>
    <div class="modal-title">New Savings Scheme</div>
    <div style="display:flex;flex-direction:column;gap:14px;">
      <div class="form-group"><label>Account</label><select id="scheme-account"></select></div>
      <div class="form-group"><label>Scheme Type</label>
        <select id="scheme-type">
          <option value="FD">Fixed Deposit (FD) — 7% p.a.</option>
          <option value="RD">Recurring Deposit (RD) — 6.5% p.a.</option>
        </select>
      </div>
      <div class="form-group"><label>Principal Amount (₹)</label><input type="number" id="scheme-principal" min="500" step="100" placeholder="10000" /></div>
      <div class="form-group"><label>Tenure (months)</label><input type="number" id="scheme-tenure" min="1" max="360" placeholder="12" /></div>
      <div id="scheme-preview" style="font-size:12px;color:var(--green);min-height:18px;"></div>
    </div>
    <div class="form-actions"><button class="btn btn-primary" onclick="createScheme()">📈 Enroll</button></div>
  </div>
</div>

<script>
// ── Utilities ─────────────────────────────────────────────────────────────────
const $ = id => document.getElementById(id);
let currentTab = 'dashboard';
let allAccounts = [];

const fmtMoney = n => {
  const v = parseFloat(n)||0;
  return (v<0?'-₹':'₹')+Math.abs(v).toFixed(2).replace(/\B(?=(\d{3})+(?!\d))/g,',');
};
const fmtDate = iso => { const d=new Date(iso); return d.toLocaleDateString()+' '+d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}); };
const escHtml = s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

// ── Theme ─────────────────────────────────────────────────────────────────────
function applyTheme(t){
  document.documentElement.setAttribute('data-theme',t);
  const icon = t==='light'?'☀️':'🌙';
  const a=$('auth-theme-btn'),b=$('main-theme-btn');
  if(a)a.textContent=icon; if(b)b.textContent=icon;
}
function toggleTheme(){
  const c=document.documentElement.getAttribute('data-theme')||'dark';
  const n=c==='dark'?'light':'dark';
  localStorage.setItem('banksim_theme',n); applyTheme(n);
}
(()=>{ applyTheme(localStorage.getItem('banksim_theme')||'dark'); })();

// ── Auth ──────────────────────────────────────────────────────────────────────
function showAuthTab(tab){
  $('form-login').style.display=tab==='login'?'flex':'none';
  $('form-register').style.display=tab==='register'?'flex':'none';
  document.querySelectorAll('.auth-tab').forEach((b,i)=>b.classList.toggle('active',(i===0&&tab==='login')||(i===1&&tab==='register')));
}

async function doLogin(){
  const username=$('login-user').value.trim();
  const password=$('login-pass').value;
  const remember=$('login-remember').checked;
  if(!username||!password){$('login-error').textContent='Username and password required.';return;}
  $('login-error').textContent='';
  const res=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password,remember})});
  const data=await res.json();
  if(data.error){$('login-error').textContent=data.error;return;}
  enterApp(data.username);
}

async function doRegister(){
  const username=$('reg-user').value.trim();
  const password=$('reg-pass').value;
  const pass2=$('reg-pass2').value;
  if(!username||!password){$('reg-error').textContent='All fields required.';return;}
  if(password!==pass2){$('reg-error').textContent='Passwords do not match.';return;}
  $('reg-error').textContent='';
  const res=await fetch('/api/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    username,password,
    full_name:$('reg-fullname').value.trim(),
    email:$('reg-email').value.trim(),
    phone:$('reg-phone').value.trim()
  })});
  const data=await res.json();
  if(data.error){$('reg-error').textContent=data.error;return;}
  enterApp(data.username);
}

async function doLogout(){
  await fetch('/api/auth/logout',{method:'POST'});
  $('main-app').style.display='none';
  $('auth-screen').style.display='flex';
  $('login-pass').value=''; allAccounts=[];
  showAuthTab('login');
}

function enterApp(username){
  $('current-username').textContent=username;
  $('auth-screen').style.display='none';
  $('main-app').style.display='block';
  loadSummary(); loadRecentTxns(); loadProfile();
}

(async function checkAuth(){
  const res=await fetch('/api/auth/me');
  const data=await res.json();
  if(data.username) enterApp(data.username);
})();

// ── Core API ──────────────────────────────────────────────────────────────────
async function api(method,path,body){
  const opts={method,headers:{'Content-Type':'application/json'}};
  if(body) opts.body=JSON.stringify(body);
  const res=await fetch(path,opts);
  if(res.status===401){doLogout();return{};}
  return res.json();
}

function showToast(msg,isErr){
  const t=$('toast');
  t.textContent=msg; t.style.background=isErr?'var(--red)':'var(--green)';
  t.classList.add('show'); clearTimeout(t._t);
  t._t=setTimeout(()=>t.classList.remove('show'),2800);
}

// ── Tab routing ───────────────────────────────────────────────────────────────
const TAB_ORDER=['dashboard','accounts','transact','history','passbook','cards','schemes','profile'];

function switchTab(tab){
  document.querySelectorAll('.panel').forEach(p=>p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('active'));
  if(tab==='new-account'){
    $('tab-accounts').classList.add('active');
    $('tab-new-account').classList.add('active');
    const idx=TAB_ORDER.indexOf('accounts');
    document.querySelectorAll('.tab')[idx].classList.add('active');
    currentTab='new-account'; return;
  }
  $(`tab-${tab}`).classList.add('active');
  const idx=TAB_ORDER.indexOf(tab);
  if(idx>=0) document.querySelectorAll('.tab')[idx].classList.add('active');
  currentTab=tab;
  if(tab==='dashboard'){loadSummary();loadRecentTxns();}
  if(tab==='accounts') loadAccounts();
  if(tab==='transact') loadAccountSelects();
  if(tab==='history')  {loadHistory();populateHistoryFilter();}
  if(tab==='passbook') populatePbSelect();
  if(tab==='cards')    loadCards();
  if(tab==='schemes')  loadSchemes();
  if(tab==='profile')  loadProfile();
}

// ── Dashboard ─────────────────────────────────────────────────────────────────
async function loadSummary(){
  const s=await api('GET','/api/summary');
  $('stat-balance').textContent=fmtMoney(s.total_balance);
  $('stat-accounts').textContent=s.total_accounts;
  $('stat-deposited').textContent=fmtMoney(s.total_deposited);
  $('stat-withdrawn').textContent=fmtMoney(s.total_withdrawn);
  $('stat-txns').textContent=s.total_transactions;
}
async function loadRecentTxns(){
  const s=await api('GET','/api/summary');
  renderTxnList('recent-txns',s.recent_transactions||[],true);
}

// ── Accounts ──────────────────────────────────────────────────────────────────
async function loadAccounts(){
  const accs=await api('GET','/api/accounts');
  allAccounts=accs;
  const grid=$('accounts-grid');
  if(!accs.length){
    grid.innerHTML=`<div class="empty-state"><div class="empty-icon">🏦</div><div class="empty-text">No accounts yet.</div></div>`;return;
  }
  grid.innerHTML=accs.map(a=>`
    <div class="account-card" id="acc-${a.id}">
      <div class="acc-type-badge">${escHtml(a.type)}</div>
      ${a.has_pin?'<span class="acc-pin-badge">🔑 PIN set</span>':''}
      <div class="acc-name">${escHtml(a.name)}</div>
      <div class="acc-balance">${fmtMoney(a.balance)}</div>
      <div class="acc-sub">Opened ${fmtDate(a.created_at)}</div>
      <div class="acc-actions">
        <button class="btn btn-primary" style="padding:6px 12px;font-size:11px;" onclick="quickTransact(${a.id})">+ Transact</button>
        <button class="btn btn-ghost" onclick="viewPassbook(${a.id})">📒</button>
        <button class="btn btn-danger" onclick="deleteAccount(${a.id})">Delete</button>
      </div>
    </div>
  `).join('');
}

async function openAccount(){
  const name=$('acc-name').value.trim();
  const initial=parseFloat($('acc-initial').value)||0;
  const pin=$('acc-pin').value.trim();
  if(!name){showToast('Account name required',true);return;}
  if(!pin||pin.length!==4||!/^\d{4}$/.test(pin)){showToast('PIN is required and must be exactly 4 digits',true);return;}
  const result=await api('POST','/api/accounts',{name,type:$('acc-type').value,initial_balance:initial,pin});
  if(result.error){showToast(result.error,true);return;}
  showToast('Account opened 🏦');
  $('acc-name').value=''; $('acc-initial').value=''; $('acc-pin').value='';
  switchTab('accounts');
}

async function deleteAccount(id){
  if(!confirm('Delete this account and all its data?'))return;
  await api('DELETE',`/api/accounts/${id}`);
  const el=$(`acc-${id}`);
  if(el){el.style.opacity='0';el.style.transform='translateY(-8px)';setTimeout(()=>el.remove(),250);}
  showToast('Account deleted'); loadSummary();
}

function quickTransact(id){switchTab('transact');setTimeout(()=>{const s=$('txn-account');if(s)s.value=id;},80);}
function viewPassbook(id){switchTab('passbook');setTimeout(()=>{const s=$('pb-account');if(s){s.value=id;loadPassbook(1);}},80);}

// ── Transact ──────────────────────────────────────────────────────────────────
async function loadAccountSelects(){
  const accs=await api('GET','/api/accounts');
  allAccounts=accs;
  populateSelect('txn-account',accs);
  populateSelect('txn-to-account',accs);
}

function populateSelect(selectId,accs){
  const sel=$(selectId); if(!sel)return;
  const prev=sel.value;
  sel.innerHTML=accs.length
    ?accs.map(a=>`<option value="${a.id}">${escHtml(a.name)} (${fmtMoney(a.balance)})</option>`).join('')
    :'<option value="">No accounts</option>';
  if(prev)sel.value=prev;
}

function onTxnTypeChange(){
  const type=$('txn-type').value;
  $('txn-to-group').style.display=type==='transfer'?'flex':'none';
  $('txn-pin-group').style.display=(type==='withdraw'||type==='transfer')?'flex':'none';
}

async function submitTransaction(){
  const account_id=parseInt($('txn-account').value)||0;
  const type=$('txn-type').value;
  const amount=parseFloat($('txn-amount').value);
  const to_account_id=parseInt($('txn-to-account').value)||0;
  const pin=$('txn-pin').value;
  const description=$('txn-desc').value.trim();
  if(!account_id){showToast('Select an account',true);return;}
  if(!amount||amount<=0||isNaN(amount)){showToast('Enter a valid amount',true);return;}
  if(type==='transfer'&&(!to_account_id||to_account_id===account_id)){showToast('Select a different destination',true);return;}
  const body={account_id,type,amount,description,pin};
  if(type==='transfer')body.to_account_id=to_account_id;
  const result=await api('POST','/api/transactions',body);
  if(result.error){showToast(result.error,true);return;}
  showToast('Transaction complete 💸');
  $('txn-amount').value=''; $('txn-desc').value=''; $('txn-pin').value='';
  loadAccountSelects(); loadSummary();
}

// ── History ───────────────────────────────────────────────────────────────────
async function loadHistory(){
  const accFilter=$('hist-filter-acc').value;
  const typeFilter=$('hist-filter-type').value;
  let url='/api/transactions?limit=200';
  if(accFilter)url+=`&account_id=${encodeURIComponent(accFilter)}`;
  const txns=await api('GET',url);
  const filtered=typeFilter?txns.filter(t=>t.type===typeFilter):txns;
  renderTxnList('history-list',filtered,false);
}

async function populateHistoryFilter(){
  const accs=await api('GET','/api/accounts');
  const sel=$('hist-filter-acc'); if(!sel)return;
  const prev=sel.value;
  sel.innerHTML='<option value="">All Accounts</option>'+accs.map(a=>`<option value="${a.id}">${escHtml(a.name)}</option>`).join('');
  if(prev)sel.value=prev;
}

// ── Passbook ──────────────────────────────────────────────────────────────────
let pbPage=1;

async function populatePbSelect(){
  const accs=await api('GET','/api/accounts');
  const sel=$('pb-account'); if(!sel)return;
  const prev=sel.value;
  sel.innerHTML='<option value="">Select account</option>'+accs.map(a=>`<option value="${a.id}">${escHtml(a.name)}</option>`).join('');
  if(prev)sel.value=prev;
}

async function loadPassbook(page=1){
  const accId=$('pb-account').value;
  if(!accId){$('passbook-content').innerHTML='<div class="empty-state"><div class="empty-icon">📒</div><div class="empty-text">Select an account.</div></div>';return;}
  pbPage=page;
  const data=await api('GET',`/api/passbook?account_id=${accId}&page=${page}`);
  if(data.error){showToast(data.error,true);return;}
  const acc=data.account;
  const txns=data.transactions;
  const rows=txns.length?txns.map(t=>{
    const isC=t.type==='deposit'||t.type==='transfer_in';
    return `<tr>
      <td>${fmtDate(t.created_at)}</td>
      <td>${escHtml(t.description||t.type)}</td>
      <td style="color:var(--green)">${isC?fmtMoney(t.amount):''}</td>
      <td style="color:var(--red)">${!isC?fmtMoney(t.amount):''}</td>
      <td>${fmtMoney(t.balance_after)}</td>
    </tr>`;
  }).join(''):`<tr><td colspan="5" style="text-align:center;padding:30px;color:var(--muted)">No entries</td></tr>`;

  $('passbook-content').innerHTML=`
    <div class="passbook-wrap" id="pb-print-area">
      <div class="passbook-header">
        <div>
          <div style="font-family:'Syne',sans-serif;font-weight:700;font-size:16px;">📒 ${escHtml(acc.name)}</div>
          <div style="font-size:12px;color:var(--muted);margin-top:4px;">A/C type: ${escHtml(acc.type)} &nbsp;·&nbsp; Balance: ${fmtMoney(acc.balance)}</div>
          <div style="font-size:11px;color:var(--muted);">Holder: ${escHtml(data.user.full_name||data.user.username)}</div>
        </div>
        <div style="font-size:11px;color:var(--muted);text-align:right;">Page ${data.page} of ${data.total_pages}<br>${data.total} entries</div>
      </div>
      <div style="overflow-x:auto;">
        <table class="passbook-table">
          <thead><tr><th>Date & Time</th><th>Description</th><th>Credit (₹)</th><th>Debit (₹)</th><th>Balance (₹)</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <div class="pg-controls">
        <button class="btn btn-ghost" onclick="loadPassbook(${page-1})" ${page<=1?'disabled':''} style="padding:6px 12px;font-size:11px;">◀ Prev</button>
        <span style="font-size:12px;color:var(--muted);">${data.page} / ${data.total_pages}</span>
        <button class="btn btn-ghost" onclick="loadPassbook(${page+1})" ${page>=data.total_pages?'disabled':''} style="padding:6px 12px;font-size:11px;">Next ▶</button>
      </div>
    </div>`;
}

function printPassbook(){
  const area=$('pb-print-area');
  if(!area){showToast('Load a passbook first',true);return;}
  const w=window.open('','_blank');
  w.document.write(`<!DOCTYPE html><html><head><title>Passbook</title>
    <style>body{font-family:monospace;padding:30px;} table{width:100%;border-collapse:collapse;} th,td{border:1px solid #ccc;padding:8px 12px;text-align:left;font-size:13px;} th{background:#f0f0f0;}</style>
    </head><body>${area.innerHTML}</body></html>`);
  w.document.close(); w.print();
}

// ── Cards ─────────────────────────────────────────────────────────────────────
async function loadCards(){
  const cards=await api('GET','/api/cards');
  const grid=$('cards-grid');
  const creditCards=cards.filter(c=>c.card_type==='credit'&&c.status==='active');
  $('credit-repay-section').style.display=creditCards.length?'block':'none';
  const repaySelect=$('repay-card');
  if(repaySelect) repaySelect.innerHTML=creditCards.map(c=>`<option value="${c.id}">${c.card_number} (${c.account_name})</option>`).join('');

  if(!cards.length){
    grid.innerHTML=`<div class="empty-state"><div class="empty-icon">💳</div><div class="empty-text">No cards issued yet.</div></div>`;return;
  }
  grid.innerHTML=cards.map(c=>{
    const isCr=c.card_type==='credit';
    const used=isCr?c.credit_used:0;
    const limit=isCr?c.credit_limit:0;
    const pct=isCr&&limit?Math.round(used/limit*100):0;
    return `<div class="card-chip ${isCr?'credit-card':'debit-card'} ${c.status==='frozen'?'frozen':''}">
      <div class="card-status-badge ${c.status==='frozen'?'frozen':''}">${c.status.toUpperCase()}</div>
      <div class="card-type-label">${isCr?'CREDIT CARD':'DEBIT CARD'} &nbsp;·&nbsp; Rupee Bank</div>
      <div class="card-number">${escHtml(c.card_number)}</div>
      <div class="card-row">
        <div><div class="card-holder" style="font-size:9px;margin-bottom:2px;">ACCOUNT</div><div class="card-holder">${escHtml(c.account_name)}</div></div>
        <div><div class="card-expiry" style="font-size:9px;margin-bottom:2px;">VALID THRU</div><div class="card-expiry">${escHtml(c.expiry)}</div></div>
      </div>
      ${isCr?`<div class="credit-info">Used: ${fmtMoney(used)} / ${fmtMoney(limit)}<div class="credit-bar"><div class="credit-fill" style="width:${pct}%"></div></div></div>`:''}
      <div style="margin-top:8px;font-size:10px;color:rgba(255,255,255,0.6);">${c.has_card_pin?'🔐 PIN set':'⚠️ No PIN set'}</div>
      <div class="card-actions">
        ${c.status==='active'?`<button class="btn btn-warn" onclick="toggleCard(${c.id},'freeze')">❄ Freeze</button>`:`<button class="btn btn-ghost" onclick="toggleCard(${c.id},'unfreeze')">▶ Unfreeze</button>`}
        <button class="btn btn-ghost" onclick="showChangeCardPinModal(${c.id})">🔐 PIN</button>
        <button class="btn btn-danger" onclick="deleteCard(${c.id})">Remove</button>
      </div>
    </div>`;
  }).join('');
}

function showIssueCardModal(){
  api('GET','/api/accounts').then(accs=>{
    const sel=$('card-account');
    sel.innerHTML=accs.map(a=>`<option value="${a.id}">${escHtml(a.name)}</option>`).join('');
    // Pre-fill delivery address from profile
    api('GET','/api/profile').then(prof=>{
      if(prof&&prof.address) $('card-delivery-address').value=prof.address;
    });
    openModal('modal-issue-card');
  });
}
function onCardTypeChange(){
  $('credit-limit-group').style.display=$('card-type').value==='credit'?'flex':'none';
}
async function issueCard(){
  const account_id=parseInt($('card-account').value);
  const card_type=$('card-type').value;
  const credit_limit=parseFloat($('card-credit-limit').value)||0;
  const card_pin=$('card-pin').value.trim();
  const delivery_address=$('card-delivery-address').value.trim();
  if(card_type==='credit'&&credit_limit<1000){showToast('Min credit limit ₹1000',true);return;}
  if(!card_pin||card_pin.length!==4||!/^\d{4}$/.test(card_pin)){showToast('Card PIN must be exactly 4 digits',true);return;}
  if(!delivery_address){showToast('Delivery address is required',true);return;}
  const result=await api('POST','/api/cards',{account_id,card_type,credit_limit,delivery_address});
  if(result.error){showToast(result.error,true);return;}
  // Set the card PIN
  const pinResult=await api('POST','/api/cards/pin',{card_id:result.id,pin:card_pin});
  if(pinResult.error){showToast('Card issued but PIN could not be set: '+pinResult.error,true);}
  closeModal('modal-issue-card');
  $('card-delivery-address').value=''; $('card-pin').value='';
  showToast(`Card issued! CVV: ${result.cvv} (note it down) · Delivering to: ${delivery_address.split('\n')[0]}`);
  loadCards();
}
async function toggleCard(id,action){
  const r=await api('POST',`/api/cards/${id}/${action}`);
  if(r.error){showToast(r.error,true);return;}
  showToast(action==='freeze'?'Card frozen ❄':'Card unfrozen ▶');
  loadCards();
}

let _cardPinTargetId=null;
function showChangeCardPinModal(cardId){
  _cardPinTargetId=cardId;
  $('change-card-pin').value='';
  $('change-card-pin-confirm').value='';
  openModal('modal-card-pin');
}
async function saveCardPin(){
  const pin=$('change-card-pin').value.trim();
  const confirm=$('change-card-pin-confirm').value.trim();
  if(!pin||pin.length!==4||!/^\d{4}$/.test(pin)){showToast('PIN must be exactly 4 digits',true);return;}
  if(pin!==confirm){showToast('PINs do not match',true);return;}
  const r=await api('POST','/api/cards/pin',{card_id:_cardPinTargetId,pin});
  if(r.error){showToast(r.error,true);return;}
  closeModal('modal-card-pin');
  showToast('Card PIN updated 🔐');
  loadCards();
}
async function deleteCard(id){
  if(!confirm('Remove this card?'))return;
  await api('DELETE',`/api/cards/${id}`);
  showToast('Card removed'); loadCards();
}
async function doRepayCredit(){
  const card_id=parseInt($('repay-card').value);
  const amount=parseFloat($('repay-amount').value);
  if(!amount||amount<=0){showToast('Enter repayment amount',true);return;}
  const r=await api('POST','/api/cards/repay',{card_id,amount});
  if(r.error){showToast(r.error,true);return;}
  showToast(`Repaid ${fmtMoney(r.repaid)} ✅`);
  $('repay-amount').value=''; loadCards(); loadSummary();
}

// ── Schemes ───────────────────────────────────────────────────────────────────
async function loadSchemes(){
  const schemes=await api('GET','/api/schemes');
  const grid=$('schemes-grid');
  if(!schemes.length){
    grid.innerHTML=`<div class="empty-state"><div class="empty-icon">📈</div><div class="empty-text">No savings schemes yet.</div></div>`;return;
  }
  grid.innerHTML=schemes.map(s=>`
    <div class="scheme-card">
      <span class="scheme-badge ${s.scheme_type}">${s.scheme_type}</span>
      <div style="font-size:12px;color:var(--muted);margin-bottom:6px;">${escHtml(s.account_name)}</div>
      <div class="scheme-amount">${fmtMoney(s.matured_amount)}</div>
      <div style="font-size:11px;color:var(--muted);margin-bottom:4px;">Principal: ${fmtMoney(s.principal)}</div>
      <div class="scheme-meta">
        Rate: ${s.rate}% p.a. &nbsp;·&nbsp; ${s.tenure_months} months<br>
        Start: ${s.start_date} &nbsp;·&nbsp; Maturity: ${s.maturity_date}
      </div>
      <span class="scheme-status ${s.status}">${s.status.toUpperCase()}</span>
      ${s.status==='active'?`<div style="margin-top:12px;"><button class="btn btn-primary" style="font-size:11px;padding:6px 14px;" onclick="redeemScheme(${s.id})">💰 Redeem</button></div>`:''}
    </div>`).join('');
}

function showSchemeModal(){
  api('GET','/api/accounts').then(accs=>{
    $('scheme-account').innerHTML=accs.map(a=>`<option value="${a.id}">${escHtml(a.name)} (${fmtMoney(a.balance)})</option>`).join('');
    openModal('modal-scheme');
  });
}
function updateSchemePreview(){
  const p=parseFloat($('scheme-principal').value)||0;
  const t=parseInt($('scheme-tenure').value)||0;
  const type=$('scheme-type').value;
  const rate=type==='FD'?7.0:6.5;
  if(p>0&&t>0){
    const mat=p*Math.pow(1+rate/100/12,t);
    $('scheme-preview').textContent=`Maturity amount: ${fmtMoney(mat)} (interest: ${fmtMoney(mat-p)})`;
  }else{$('scheme-preview').textContent='';}
}
// live preview
['scheme-principal','scheme-tenure','scheme-type'].forEach(id=>{
  document.addEventListener('input',e=>{if(e.target&&e.target.id===id)updateSchemePreview();});
  document.addEventListener('change',e=>{if(e.target&&e.target.id===id)updateSchemePreview();});
});

async function createScheme(){
  const account_id=parseInt($('scheme-account').value);
  const scheme_type=$('scheme-type').value;
  const principal=parseFloat($('scheme-principal').value);
  const tenure_months=parseInt($('scheme-tenure').value);
  if(!principal||principal<500){showToast('Min principal ₹500',true);return;}
  if(!tenure_months||tenure_months<1){showToast('Enter valid tenure',true);return;}
  const r=await api('POST','/api/schemes',{account_id,scheme_type,principal,tenure_months});
  if(r.error){showToast(r.error,true);return;}
  closeModal('modal-scheme'); showToast('Scheme enrolled 📈');
  loadSchemes(); loadSummary();
}
async function redeemScheme(id){
  if(!confirm('Redeem this scheme? Only possible after maturity date.'))return;
  const r=await api('POST',`/api/schemes/${id}/redeem`);
  if(r.error){showToast(r.error,true);return;}
  showToast(`Credited ${fmtMoney(r.credited)} 💰`);
  loadSchemes(); loadSummary();
}

// ── Profile ───────────────────────────────────────────────────────────────────
let _profileSnapshot={};

function enableProfileEdit(){
  // Snapshot current values for cancel
  _profileSnapshot={
    full_name:$('prof-fullname').value,
    phone:$('prof-phone').value,
    email:$('prof-email').value,
    address:$('prof-address').value
  };
  ['prof-fullname','prof-phone','prof-email','prof-address'].forEach(id=>$(id).removeAttribute('disabled'));
  $('prof-edit-btn').style.display='none';
  $('prof-save-btn').style.display='';
  $('prof-cancel-btn').style.display='';
  $('prof-fullname').focus();
}

function cancelProfileEdit(){
  $('prof-fullname').value=_profileSnapshot.full_name||'';
  $('prof-phone').value=_profileSnapshot.phone||'';
  $('prof-email').value=_profileSnapshot.email||'';
  $('prof-address').value=_profileSnapshot.address||'';
  ['prof-fullname','prof-phone','prof-email','prof-address'].forEach(id=>$(id).setAttribute('disabled',''));
  $('prof-edit-btn').style.display='';
  $('prof-save-btn').style.display='none';
  $('prof-cancel-btn').style.display='none';
}

async function loadProfile(){
  const prof=await api('GET','/api/profile');
  if(prof.error)return;
  $('prof-username').value=prof.username||'';
  $('prof-fullname').value=prof.full_name||'';
  $('prof-phone').value=prof.phone||'';
  $('prof-email').value=prof.email||'';
  $('prof-address').value=prof.address||'';
  // Ensure read-only state on load
  ['prof-fullname','prof-phone','prof-email','prof-address'].forEach(id=>$(id).setAttribute('disabled',''));
  $('prof-edit-btn').style.display='';
  $('prof-save-btn').style.display='none';
  $('prof-cancel-btn').style.display='none';
  // populate pin account select
  const accs=await api('GET','/api/accounts');
  $('pin-account').innerHTML=accs.map(a=>`<option value="${a.id}">${escHtml(a.name)} ${a.has_pin?'(PIN set)':''}</option>`).join('');
}
async function saveProfile(){
  const r=await api('POST','/api/profile',{
    full_name:$('prof-fullname').value.trim(),
    phone:$('prof-phone').value.trim(),
    email:$('prof-email').value.trim(),
    address:$('prof-address').value.trim()
  });
  if(r.error){showToast(r.error,true);return;}
  ['prof-fullname','prof-phone','prof-email','prof-address'].forEach(id=>$(id).setAttribute('disabled',''));
  $('prof-edit-btn').style.display='';
  $('prof-save-btn').style.display='none';
  $('prof-cancel-btn').style.display='none';
  showToast('Profile saved 💾');
}
async function setPin(){
  const account_id=parseInt($('pin-account').value);
  const pin=$('pin-new').value;
  if(!pin||pin.length!==4||!/^\d{4}$/.test(pin)){showToast('PIN must be exactly 4 digits',true);return;}
  const r=await api('POST','/api/accounts/pin',{account_id,pin});
  if(r.error){showToast(r.error,true);return;}
  showToast('PIN updated 🔑'); $('pin-new').value=''; loadProfile();
}

// ── Render txn list ───────────────────────────────────────────────────────────
const TXN_ICONS={deposit:'📥',withdraw:'📤',transfer_out:'➡️',transfer_in:'⬅️',card_spend:'💳'};
function renderTxnList(containerId,txns,showAccName){
  const el=$(containerId); if(!el)return;
  if(!txns||!txns.length){el.innerHTML=`<div class="empty-state"><div class="empty-icon">📭</div><div class="empty-text">No transactions yet.</div></div>`;return;}
  const isCredit=t=>t.type==='deposit'||t.type==='transfer_in';
  el.innerHTML=txns.map(t=>`
    <div class="txn-item">
      <div class="txn-icon ${t.type}">${TXN_ICONS[t.type]||'🔄'}</div>
      <div class="txn-info">
        <div class="txn-desc">${escHtml(t.description||t.type)}</div>
        <div class="txn-meta">${showAccName&&t.account_name?escHtml(t.account_name)+' &nbsp;·&nbsp; ':''} ${fmtDate(t.created_at)}</div>
      </div>
      <div>
        <div class="txn-amount ${isCredit(t)?'credit':'debit'}">${isCredit(t)?'+':'-'}${fmtMoney(t.amount)}</div>
        <div class="txn-balance">bal: ${fmtMoney(t.balance_after)}</div>
      </div>
    </div>`).join('');
}

// ── Modal helpers ─────────────────────────────────────────────────────────────
function openModal(id){ $(id).classList.add('open'); }
function closeModal(id){ $(id).classList.remove('open'); }
document.addEventListener('click',e=>{ if(e.target.classList.contains('modal-backdrop'))e.target.classList.remove('open'); });
</script>
</body>
</html>"""

# ─── HTTP Server ──────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args): pass

    def send_json(self, data, code=200, extra_headers=None):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, html):
        body = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def get_current_user(self):
        return get_user_from_token(get_token_from_headers(self.headers))

    def require_auth(self):
        user = self.get_current_user()
        if not user:
            self.send_json({"error": "Unauthorized"}, 401)
        return user

    def do_GET(self):
        parsed = urlparse(self.path)
        path   = parsed.path
        params = parse_qs(parsed.query)

        if path == "/":
            self.send_html(HTML)
        elif path == "/api/auth/me":
            user = self.get_current_user()
            self.send_json({"username": user["username"] if user else None})
        elif path == "/api/accounts":
            user = self.require_auth()
            if user: self.send_json(get_accounts(user["id"]))
        elif path == "/api/summary":
            user = self.require_auth()
            if user: self.send_json(get_summary(user["id"]))
        elif path == "/api/transactions":
            user = self.require_auth()
            if user:
                acc_id = params.get("account_id", [None])[0]
                limit  = int(params.get("limit", [200])[0])
                self.send_json(get_transactions(user["id"], acc_id, limit))
        elif path == "/api/passbook":
            user = self.require_auth()
            if user:
                acc_id  = params.get("account_id", [None])[0]
                page    = int(params.get("page", [1])[0])
                per_page= int(params.get("per_page", [20])[0])
                if not acc_id:
                    self.send_json({"error": "account_id required"}, 400)
                else:
                    self.send_json(get_passbook(int(acc_id), user["id"], page, per_page))
        elif path == "/api/cards":
            user = self.require_auth()
            if user:
                acc_id = params.get("account_id", [None])[0]
                self.send_json(get_cards(user["id"], acc_id))
        elif path == "/api/schemes":
            user = self.require_auth()
            if user:
                acc_id = params.get("account_id", [None])[0]
                self.send_json(get_schemes(user["id"], acc_id))
        elif path == "/api/profile":
            user = self.require_auth()
            if user: self.send_json(get_profile(user["id"]))
        else:
            self.send_json({"error": "Not found"}, 404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = json.loads(self.rfile.read(length)) if length else {}
        path   = self.path

        if path == "/api/auth/register":
            username = body.get("username", "").strip()
            password = body.get("password", "")
            if not username or not password:
                self.send_json({"error": "Username and password required."}, 400); return
            user = create_user(username, password)
            if not user:
                self.send_json({"error": "Username already taken."}, 400); return
            # Save optional profile fields
            update_profile(user["id"], {
                "full_name": body.get("full_name", ""),
                "phone": body.get("phone", ""),
                "email": body.get("email", ""),
                "address": "",
            })
            token   = create_auth_token(user["id"])
            max_age = 60*60*24*30
            cookie  = f"auth_token={token}; Path=/; HttpOnly; Max-Age={max_age}"
            self.send_json({"username": user["username"]}, extra_headers={"Set-Cookie": cookie})

        elif path == "/api/auth/login":
            user = verify_user(body.get("username",""), body.get("password",""))
            if not user:
                self.send_json({"error": "Invalid username or password."}, 401); return
            token = create_auth_token(user["id"])
            remember = body.get("remember", False)
            cookie = f"auth_token={token}; Path=/; HttpOnly; Max-Age={60*60*24*30}" if remember \
                     else f"auth_token={token}; Path=/; HttpOnly"
            self.send_json({"username": user["username"]}, extra_headers={"Set-Cookie": cookie})

        elif path == "/api/auth/logout":
            token = get_token_from_headers(self.headers)
            if token: delete_auth_token(token)
            self.send_json({"success": True}, extra_headers={"Set-Cookie": "auth_token=; Path=/; HttpOnly; Max-Age=0"})

        elif path == "/api/accounts":
            user = self.require_auth()
            if user: self.send_json(create_account(body, user["id"]), 201)

        elif path == "/api/accounts/pin":
            user = self.require_auth()
            if user:
                r = set_account_pin(int(body.get("account_id",0)), user["id"], body.get("pin",""))
                self.send_json(r, 400 if "error" in r else 200)

        elif path == "/api/transactions":
            user = self.require_auth()
            if user:
                result = do_transaction(body, user["id"])
                self.send_json(result, 400 if "error" in result else 201)

        elif path == "/api/cards":
            user = self.require_auth()
            if user:
                r = issue_card(int(body.get("account_id",0)), user["id"],
                               body.get("card_type","debit"),
                               body.get("credit_limit",0),
                               body.get("delivery_address",""))
                self.send_json(r, 400 if "error" in r else 201)

        elif path.startswith("/api/cards/") and path.endswith("/freeze"):
            user = self.require_auth()
            if user:
                card_id = int(path.split("/")[-2])
                self.send_json(toggle_card(card_id, user["id"], "freeze"))

        elif path.startswith("/api/cards/") and path.endswith("/unfreeze"):
            user = self.require_auth()
            if user:
                card_id = int(path.split("/")[-2])
                self.send_json(toggle_card(card_id, user["id"], "unfreeze"))

        elif path == "/api/cards/repay":
            user = self.require_auth()
            if user:
                r = repay_credit(int(body.get("card_id",0)), user["id"], body.get("amount",0))
                self.send_json(r, 400 if "error" in r else 200)

        elif path == "/api/cards/pin":
            user = self.require_auth()
            if user:
                r = set_card_pin(int(body.get("card_id",0)), user["id"], body.get("pin",""))
                self.send_json(r, 400 if "error" in r else 200)

        elif path == "/api/schemes":
            user = self.require_auth()
            if user:
                r = create_scheme(int(body.get("account_id",0)), user["id"],
                                  body.get("scheme_type","FD"),
                                  body.get("principal",0),
                                  body.get("tenure_months",12))
                self.send_json(r, 400 if "error" in r else 201)

        elif path.startswith("/api/schemes/") and path.endswith("/redeem"):
            user = self.require_auth()
            if user:
                scheme_id = int(path.split("/")[-2])
                r = redeem_scheme(scheme_id, user["id"])
                self.send_json(r, 400 if "error" in r else 200)

        elif path == "/api/profile":
            user = self.require_auth()
            if user:
                r = update_profile(user["id"], body)
                self.send_json(r)

        else:
            self.send_json({"error": "Not found"}, 404)

    def do_DELETE(self):
        user = self.require_auth()
        if not user: return
        if self.path.startswith("/api/accounts/"):
            acc_id = int(self.path.split("/")[-1])
            self.send_json(delete_account(acc_id, user["id"]))
        elif self.path.startswith("/api/cards/"):
            card_id = int(self.path.split("/")[-1])
            self.send_json(delete_card(card_id, user["id"]))
        else:
            self.send_json({"error": "Not found"}, 404)


# ─── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    PORT = 8080
    server = HTTPServer(("", PORT), Handler)
    print(f"""
  ╔══════════════════════════════════════════╗
  ║       BankSim v2 — Enhanced Edition      ║
  ╠══════════════════════════════════════════╣
  ║  ✦ Account PIN protection                ║
  ║  ✦ Passbook with print support           ║
  ║  ✦ Debit & Credit card management        ║
  ║  ✦ FD / RD savings schemes               ║
  ║  ✦ Persistent user profile               ║
  ║  ✦ Data stored in: {DB_FILE:<20}║
  ╠══════════════════════════════════════════╣
  ║  → http://localhost:{PORT}                 ║
  ║  Press Ctrl+C to stop                    ║
  ╚══════════════════════════════════════════╝
""")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Server stopped.")
