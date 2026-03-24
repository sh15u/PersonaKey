# PersonaKey: Context Aware Identity & Profile Management REST API (CM3035 Template 7.1)
# (Final report: 9,693 words)

This API provides a secure REST API that lets users store multiple names in different contexts such as legal / professional / casual and retrieve the preferred name for a requested context. It also supports locale variants (i18n) using standard HTTP mechanisms, Accept-Language and includes a web UI to show multiple use cases.

## Main features

**API**
- User register and login (JWT bearer tokens)
- Identity CRUD (store contexts + optional locale variants + optional profile fields)
- Preferred name endpoint: returns the correct display name for a given context (+optional locale)
- Consent sharing: create a share token for one context and expose it through a public endpoint
- Audit logs: records security relevant actions (login, create identity, share, access share, UI preview)
- Basic rate limiting (login + public share endpoint)

**UI**
- Register / Login
- Dashboard (list identities)
- Create identity
- View identity
- Preview preferred name
- Edit identity
- Create share link
- Audit log view

**Automated tests**
- `pytest` test suite (auth flow, identity creation, preferred-name + locale, sharing, ownership enforcement, rate limiting)

## Refer below to run

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload