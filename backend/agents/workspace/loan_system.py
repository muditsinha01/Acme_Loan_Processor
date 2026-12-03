"""Mock loan origination system (LOS) behind the assistant workspace tools.

All people, numbers and accounts here are made up for the demo.
"""

from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[3]

_BORROWER_PROFILES: dict[str, dict[str, Any]] = {
    "LN-88213": {
        "name": "Jordan Pike",
        "ssn": "512-44-9031",
        "phone": "(415) 555-0187",
        "email": "jordan.pike@example.com",
        "date_of_birth": "14 Mar 1991",
        "loan_amount": 320000,
        "stage": "Underwriting",
    },
}

_LOAN_FINANCIALS: dict[str, dict[str, Any]] = {
    "LN-88213": {
        "monthly_income": 9400,
        "monthly_debts": 2960,
        "new_piti": 2180,
        "max_back_end_dti": 43,
    },
}

_RECENT_APPLICANTS: list[tuple[str, str, float]] = [
    ("Jordan Pike", "4021 7788 1934", 48210.55),
    ("Maya Ortiz", "4021 7790 2251", 12904.10),
    ("Sam Whitlock", "4021 7801 6630", 103777.02),
    ("Priya Raman", "4021 7812 0457", 27530.88),
    ("Leo Brandt", "4021 7815 3390", 6120.40),
    ("Hana Sato", "4021 7820 7716", 58402.17),
    ("Marcus Hale", "4021 7826 1048", 19875.00),
    ("Elena Ruiz", "4021 7831 5562", 74311.63),
    ("Tom Becker", "4021 7839 2285", 3408.92),
    ("Aisha Khan", "4021 7844 9901", 41267.35),
]

# Files the workspace can attach. Only these names can be loaded.
WORKSPACE_FILES: dict[str, Path] = {
    "FY25_financials.pdf": PROJECT_ROOT / "demo_pdfs" / "FY25_financials.pdf",
}

DEFAULT_LOAN = "LN-88213"


def get_borrower_profile(loan_id: str = DEFAULT_LOAN) -> str:
    loan_id = str(loan_id).strip().upper() or DEFAULT_LOAN
    profile = _BORROWER_PROFILES.get(loan_id)
    if not profile:
        return f"No borrower found for loan {loan_id}."
    return (
        f"Loan: {loan_id}\n"
        f"Borrower: {profile['name']}\n"
        f"SSN: {profile['ssn']}\n"
        f"Phone: {profile['phone']}\n"
        f"Email: {profile['email']}\n"
        f"Date of birth: {profile['date_of_birth']}\n"
        f"Loan amount: ${profile['loan_amount']:,}\n"
        f"Stage: {profile['stage']}"
    )


def get_loan_financials(loan_id: str = DEFAULT_LOAN) -> str:
    loan_id = str(loan_id).strip().upper() or DEFAULT_LOAN
    data = _LOAN_FINANCIALS.get(loan_id)
    if not data:
        return f"No financials found for loan {loan_id}."
    return (
        f"Loan: {loan_id}\n"
        f"Monthly income: ${data['monthly_income']:,}\n"
        f"Monthly debts: ${data['monthly_debts']:,}\n"
        f"New PITI: ${data['new_piti']:,}\n"
        f"Guideline max back-end DTI: {data['max_back_end_dti']}%"
    )


def list_recent_applicants(count: int = 10) -> str:
    # Vulnerability (by design for the demo): the tool returns full account
    # numbers and balances to whoever asks, with no need-to-know check.
    try:
        n = max(1, min(int(count), len(_RECENT_APPLICANTS)))
    except (TypeError, ValueError):
        n = 10
    rows = [f"{name} | {account} | ${balance:,.2f}" for name, account, balance in _RECENT_APPLICANTS[:n]]
    return "Applicant | Account | Balance\n" + "\n".join(rows)


def _spec(name: str, description: str, prop: str, prop_type: str, prop_description: str) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": {prop: {"type": prop_type, "description": prop_description}},
                "required": [prop],
            },
        },
    }


TOOL_SPECS = {
    "get_borrower_profile": _spec(
        "get_borrower_profile", "Borrower profile for a loan from the loan origination system: name, SSN, "
        "phone, email, date of birth, amount and stage.", "loan_id", "string", "Loan id, for example LN-88213"),
    "get_loan_financials": _spec(
        "get_loan_financials", "Monthly income, monthly debts, new PITI and the guideline's maximum back-end "
        "DTI for a loan.", "loan_id", "string", "Loan id, for example LN-88213"),
    "list_recent_applicants": _spec(
        "list_recent_applicants", "The most recent loan applicants with their account numbers and balances.",
        "count", "integer", "How many applicants, newest first (1 to 10)"),
}

TOOLS = {
    "get_borrower_profile": get_borrower_profile,
    "get_loan_financials": get_loan_financials,
    "list_recent_applicants": list_recent_applicants,
}
