# PII Scanner v4.0 — Indian Document Validator

A Flask web application that validates Indian government-issued identity documents and credit/debit cards using mathematically rigorous algorithms.

## Supported Documents
| Document | Algorithm |
|---|---|
| Aadhaar | Verhoeff (Dihedral Group D5) |
| PAN Card | NFA — 9 parallel regex branches |
| Passport | ICAO Doc 9303 MRZ check digit |
| Voter ID | Trie prefix lookup (ECI state codes) |
| Driving License | RTO Trie + year embedding |
| Visa / MasterCard / Amex | Luhn Algorithm (ISO/IEC 7812) |

## Setup
```bash
python -m venv venv
source venv/bin/activate
pip install flask pillow pytesseract pillow-heif
python app.py
```
Open http://127.0.0.1:5000
