# Agentic Commerce Gateway Sandbox (UCP + AP2)

A runnable reference for **agent-initiated card payments, seen from the acquirer**. A UCP merchant
sells to an AI shopping agent. The user approves the exact cart on a Trusted Surface, which produces
AP2 mandates. The **acquirer gateway** verifies the mandate chain before mapping the payment to an
ISO 8583-style authorization for a simulated issuer.

No test MID or processor sandbox is needed. The network and issuer are simulated.

**Questions it answers in code:** *Who authorized this payment? Which credential was presented?
What did the acquirer verify? What does the issuer see? What evidence exists for a dispute?*

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt   # once
.venv/bin/uvicorn acg.app:app --port 8000
```

- **http://localhost:8000/demo**: pick items, choose a scenario, approve or decline on the Trusted
  Surface, then click through to the tracer for that run.
- **http://localhost:8000/trace**: swimlane view of every message and check between the five
  parties. Click any row to see its JSON with JWS and SD-JWT values decoded. Each run is linked as `/trace?run=<id>`.
- **CLI:** `.venv/bin/python -m demo.run_demo` runs every scenario (add `--scenario <name>` for one, step by step).
- **Tests:** `.venv/bin/pytest -q`

## Parties

| Party | AP2 role | Path | What it does |
|---|---|---|---|
| Shopping Agent + Agent Provider | Shopping Agent, Trusted Surface | `/agent` | Discovers the merchant and builds the checkout. The Trusted Surface shows the exact cart; the provider key signs the mandates. The agent never holds that key. |
| Credential Provider | Credential Provider | `/cp` | Verifies the Payment Mandate, then issues a network token + cryptogram **scoped to that transaction, amount and payee** (CP-signed JWS). |
| Merchant | Merchant (UCP business) | `/merchant` | Serves `/.well-known/ucp`, negotiates AP2, signs every checkout (`ap2.merchant_authorization`) and verifies the Checkout Mandate at `complete`. |
| **Acquirer Gateway** | Merchant Payment Processor | `/gateway` | Abstract API. Runs 8 AP2 checks, then a swappable network adapter (ISO 8583). Signs a Payment Receipt and stores dispute and recon evidence. |
| Network / Issuer | — | `/issuer` | Validates the cryptogram against the AP2 transaction and approves or declines (DE39). |

## Gateway API (what merchants integrate against)

```http
POST /gateway/v1/payments/authorize
Authorization: Bearer <merchant API key>    ← identifies the boarded merchant (MID); body identity is never trusted

{ "merchant_reference": "chk_…",
  "amount": { "value": 28834, "currency": "USD" },
  "checkout_jwt": "<merchant-signed checkout (JWS)>",
  "payment_token": { "payment_mandate": "<SD-JWT>", "credential": "<CP-signed scoped token>" } }
```

**Responses:**
- **`200 approved` / `402 declined`:** the result plus a signed AP2 Payment Receipt.
- **`422 rejected`:** an AP2 check failed and nothing was sent to the network. The body includes the code and the list of checks.

**Other endpoints:**
- `GET /v1/payments/{id}`: payment status.
- `GET /v1/evidence/{transaction_id}`: dispute and recon evidence, visible only to the merchant that owns it. Contains the mandate, checkout JWT, 0100/0110 and receipt.

### The 8 checks (`acg/gateway/ap2_verify.py`)

| # | Check | Failure code |
|---|---|---|
| 1 | Payment Mandate signed by a **trusted agent provider** key | `mandate_invalid_signature` |
| 2 | SD-JWT disclosure digests intact; `vct == mandate.payment.1` | `invalid_credential` |
| 3 | Within the mandate's `iat`/`exp` window | `mandate_expired` |
| 4 | `transaction_id == sha256(checkout_jwt)`: bound to *this* checkout | `mandate_scope_mismatch` |
| 5 | Auth amount and currency == what the user approved | `amount_mismatch` |
| 6 | Mandate payee == the **boarded** merchant for this API key/MID | `payee_mismatch` |
| 7 | Credential signed by the CP and scoped to this transaction, amount and payee | `credential_scope_mismatch` / `invalid_credential` |
| 8 | `transaction_id` not used before (claimed only after 1–7 pass) | `replay_detected` |

## Scenarios

| Scenario | Who attacks | Stopped by | Code |
|---|---|---|---|
| Normal purchase | — | approved | — |
| User declines on Trusted Surface | — | Agent Provider | `user_declined` |
| Agent rewrites the cart price | agent | Merchant | `merchant_authorization_invalid` |
| Agent skips the Checkout Mandate | agent | Merchant | `mandate_required` |
| Agent forges mandates with its own key | agent | Credential Provider | `mandate_invalid_signature` |
| Agent edits the signed Payment Mandate | agent | Gateway | `invalid_credential` |
| Merchant up-charges at authorization | merchant | Gateway | `amount_mismatch` |
| Token presented by a different merchant | merchant | Gateway | `payee_mismatch` |
| Replay an approved authorization | merchant | Gateway | `replay_detected` |
| Mandate presented too late | — | Gateway | `mandate_expired` |
| Issuer declines | — | Issuer | `issuer_declined_05` |

## ISO 8583 mapping (`acg/gateway/adapters/iso8583.py`)

| Field | Value | Status |
|---|---|---|
| MTI | `0100` / `0110` | standard |
| DE2 / DE14 | DPAN (network token) / token expiry | standard |
| DE3, DE4, DE7, DE11, DE37, DE49 | purchase, amount (minor units), time, STAN, RRN, currency | standard |
| DE18, DE41, DE42, DE43 | MCC, terminal, **MID from boarding**, merchant name/location | standard |
| DE22 / DE25 | `810` / `59` | **PLACEHOLDER**: network-specific values for agent-initiated token e-commerce |
| `token_data` | cryptogram, ECI, token requestor ID | **PLACEHOLDER placement** (e.g. Visa F126, MC DE48) |
| `agentic_data` | AP2 transaction_id, mode, payment-mandate hash, agent provider id, merchant website | **PLACEHOLDER**: to be mapped to Visa Intelligent Commerce / Mastercard Agent Pay specs |

## Spec basis and deliberate deviations

The build follows **UCP `2026-08-25`** (checkout + AP2 Mandates extension) and **AP2 v0.2** (2026-04-28).

**What matches the specs:**
- **Merchant signature:** `ap2.merchant_authorization` is a detached ES256 JWS over JCS(checkout minus `ap2`).
- **Checkout Mandate:** `vct mandate.checkout.1`, containing `checkout_jwt` and `checkout_hash`.
- **Payment Mandate:** `vct mandate.payment.1`, with `transaction_id = sha256(checkout_jwt)`, `payee`, integer minor-unit amount and instrument. It is carried in `payment.instruments[].credential.token`.
- **Receipts and error codes:** AP2 receipt shapes; UCP error codes `mandate_required`, `mandate_scope_mismatch`, `merchant_authorization_invalid` and others.

**Deviations and simplifications:**
- **Detached vs attached JWS:** UCP signs the checkout with a *detached* JWS, but AP2 expects an *attached* `checkout_jwt`. Here the attached form is the same signature with the payload re-attached.
- **`checkout.merchant`:** a sandbox extension carrying the payee identity inside the merchant-signed payload. UCP `2026-08-25` has no payee field.
- **Composite token as an object:** `credential.token` is shown as a JSON object for readability. A production handler would serialize it.
- **JCS subset:** floats are rejected rather than serialized per RFC 8785.
- **Not built:** open/autonomous mandates and key-binding JWTs, nested selective disclosure, HTTP message signatures on UCP requests, and MCP/A2A transports.

## Roadmap

1. **Phase 2: Human-not-present.** Open mandates with `cnf` keys, agent-signed closed mandates (KB-JWT), and the `amount_range` / `allowed_payees` / `budget` / `agent_recurrence` constraints. Budget state lives at the gateway or CP.
2. **Phase 3: Agent identity (PAP).** Add an identity check alongside the mandate checks once the Personal Agent Protocol spec is available.
3. **Network mapping.** Replace the PLACEHOLDER fields with Visa and Mastercard agentic field definitions. Add a second adapter (e.g. a processor sandbox) behind the same API.

## Live deployment (Cloudflare)

Live at **https://acg.jamesvibecode.com** (`/demo` and `/trace`), running on Cloudflare Python Workers.

- Static assets serve the pages. Everything else goes to one Durable Object, which runs the unchanged FastAPI app in-process, so a demo run survives between "start" and "approve".
- When the Durable Object starts cold, it replays all scenarios so the tracer is never empty. The first request after an idle period takes about 10 s.
- Deploy: `cd cloudflare && ./build.sh deploy` (needs `uv`, and a Wrangler login). Local run in the Workers runtime: `./build.sh dev`.
