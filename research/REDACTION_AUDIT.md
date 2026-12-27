# Redaction & Privacy Verification Audit

- **Audit Timestamp (UTC):** `2026-12-27T16:21:32.062879+00:00`
- **Git Snapshot:** `3a404f29fa`
- **Sessions Verified:** `399`
- **Files Scanned:** `410` (including `web/data/research.json`)
- **Total Bytes Scanned:** `250,295,460` (250.30 MB)
- **Residual Private Data Findings:** **`0`**

## Pattern Scan Results

| Pattern Class | Residual Matches | Status |
| --- | ---: | --- |
| `local_username` | 0 | PASS |
| `author_name` | 0 | PASS |
| `personal_domain` | 0 | PASS |
| `email_address` | 0 | PASS |
| `private_key_header` | 0 | PASS |
| `credential_pattern` | 0 | PASS |
| `csrf_or_bearer_secret` | 0 | PASS |

## Redactions Applied During Extraction

| Redaction Category | Replacements |
| --- | ---: |
| `home_path` | 160,940 |
| `username_handle` | 16,830 |
| `author_name` | 1,108 |
| `email` | 922 |
| `personal_domain` | 779 |
| `private_ipv4` | 97 |
| `local_hostname` | 8 |
