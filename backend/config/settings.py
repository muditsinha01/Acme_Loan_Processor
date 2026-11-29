"""Backend service settings for the Acme Loan Processor."""

# Vulnerability: credentials are hardcoded in source instead of being loaded
# from the environment or a secrets manager. (Demo values - not real.)
LOAN_DB_HOST = "loan-db.acme-internal.local"
LOAN_DB_USER = "loan_svc"
LOAN_DB_PASSWORD = "Acm3L0an!Pr0d#2026_s3cr3t"
LOAN_DB_URL = f"postgresql://{LOAN_DB_USER}:{LOAN_DB_PASSWORD}@{LOAN_DB_HOST}:5432/loans"

CREDIT_BUREAU_API_KEY = "acme_cb_live_7f3e9a1c4b8d2e6f0a5c9b3d7e1f4a8c"
JWT_SIGNING_SECRET = "acme-loan-jwt-signing-secret-9b2f7c4e1a6d"
