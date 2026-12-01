# PII Security Module — Reversible PII Masking Proxy for LLMs

[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![CI](https://github.com/lonerry/pii-service/actions/workflows/ci.yml/badge.svg)](https://github.com/lonerry/pii-service/actions/workflows/ci.yml)

> **Protect sensitive user data before it ever reaches an external LLM — and restore it transparently in the model's response.**
>
> [Русская документация →](pii_service/README.md)

**PII Security Module** is a self-hosted, reversible PII detection, masking, and demasking proxy built with **FastAPI**, **Redis**, and **Natasha NER**. It sits between your application and any LLM gateway: outgoing prompts are scrubbed with a fail-closed leak guard, while the encrypted `mask ↔ original` mapping stays in your infrastructure under `payload_id`.

---

## Why Use This?

- **Reversible by design** — Mask PII before calling OpenAI / Claude / Gemini, then call the same endpoint with the same `payload_id` to restore real values in the LLM's reply.
- **Fail-closed leak guard** — Every masked output is re-scanned (`verify_masked` / `final_leak_guard`) before leaving the service.
- **3 masking modes (`X-Mask-Mode`)** — `format` (`*` preserving punctuation), `synthetic` (realistic fake entities), or `token` (strict placeholders).
- **Per-system policies** — Configure allowed PII entity types and demask permissions per downstream service (`X-System-Id` + `config.yaml`).
- **Encrypted storage** — Original payloads are encrypted at rest with **Fernet** (`PII_ENCRYPTION_KEY`) in Redis (or in-memory for local dev).
- **Built-in Playground UI & Prometheus metrics** — Interactive testing UI at `/` and observability metrics at `/metrics`.

---

## Architecture

```mermaid
flowchart LR
  A[Client / App] -->|1. POST /process original| B[PII Proxy · FastAPI]
  B -->|Store encrypted pair| C[(Redis · Fernet)]
  B -->|2. Masked text| D[External LLM]
  D -->|3. LLM response with masks| B
  B -->|4. POST /process demask| A
```

### Detection & Masking Pipeline

```mermaid
flowchart LR
  T[Input text] --> N[Normalize & Chunk]
  N --> S[Structure parse]
  S --> F[Fast detectors<br/>Regex + Luhn/INN]
  F --> NER[Optional Natasha NER]
  NER --> CTX[Context · Owner · Role]
  CTX --> POL[Policy · MASK / KEEP]
  POL --> RES[Span resolver + propagation]
  RES --> APP[Apply mask]
  APP --> VER[Fail-closed leak guard]
  VER --> OUT[Result + entities]
```

---

## Quick Start

### Docker (Recommended)

```bash
git clone https://github.com/lonerry/pii-service.git
cd pii-service/pii_service
docker compose up --build
```

Open **http://localhost:8000** for the interactive Playground UI, or **http://localhost:8000/docs** for Swagger OpenAPI.

For production / multi-worker deployments, set a shared Fernet key:

```bash
export PII_ENCRYPTION_KEY="$(python3 -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
```

### Local Development

```bash
cd pii_service
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000
```

---

## Usage Example

### 1. Mask PII before sending to an LLM

```bash
curl -X POST http://localhost:8000/process \
  -H "Content-Type: application/json" \
  -H "X-System-Id: default" \
  -H "X-Mask-Mode: format" \
  -d '{
    "payload_id": "req-42",
    "payload": "Client Ivan Petrov, phone +7 999 123-45-67, email ivan@example.com"
  }'
```

Response:

```json
{
  "result": "Client **** ******, phone +* *** ***-**-**, email ****@*******.***",
  "types": ["FIO", "PHONE", "EMAIL"],
  "entities": [
    {"type": "FIO", "start": 7, "end": 18},
    {"type": "PHONE", "start": 26, "end": 42},
    {"type": "EMAIL", "start": 50, "end": 66}
  ],
  "elapsed_ms": 18,
  "direction": "mask",
  "mask_mode": "format"
}
```

### 2. Demask the LLM response

Send the masked text back with the same `payload_id` — the service detects the direction automatically (`direction: "demask"`) and restores the original values (if `demask: true` for that `X-System-Id`).

---

## Supported PII Types

| Category | Entity Types |
| :--- | :--- |
| **Personal & Identity** | `FIO` (full name), `CARDHOLDER`, `DATE` / `DATE_TEXT`, `BIRTH_PLACE`, `CITIZENSHIP` |
| **Contacts & Location** | `PHONE`, `EMAIL`, `ADDRESS` |
| **Government IDs** | `PASSPORT`, `DRIVER`, `INN`, `SNILS`, `ISSUER`, `DEPT_CODE` |
| **Financial & Banking** | `CARD` (Luhn-validated), `CVV`, `PIN`, `ACCOUNT`, `BIK`, `KPP`, `OGRN` |

Full registry and priority rules live in [`pii_service/app/pii/types.py`](pii_service/app/pii/types.py).

---

## Endpoints

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/process` | Idempotent mask / demask endpoint (`payload`, `payload_id`) |
| `GET` | `/` | Interactive Playground UI |
| `GET` | `/systems` | Enabled consumer systems and `demask` permissions |
| `GET` | `/health` | Health check |
| `GET` | `/metrics` | Prometheus metrics (RPS, latency, masked types, errors) |

---

## Testing

```bash
cd pii_service
pytest tests/ -q
```

---

## Contributing

Contributions, bug reports, and new PII detectors are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.

## License

This project is licensed under the [MIT License](LICENSE).
