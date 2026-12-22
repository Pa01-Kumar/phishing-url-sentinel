# Phishing URL Sentinel

A full-stack cybersecurity application that detects phishing URLs, malicious QR codes (Quishing), and social engineering emails using a hybrid approach combining machine learning, real-time heuristic analysis, Zero-Trust scoring, and threat intelligence.

**Live Demo:** [Phishing URL Sentinel](https://phishing-sentinel-two.vercel.app)

## Features

### 1. Machine Learning Detection
Analyzes URL character patterns using the Hugging Face Inference API and the `Eason918/malicious-url-detector` model, with graceful fallback when `HF_TOKEN` is unconfigured or the API times out.

### 2. Real-Time Heuristic Analysis
- **WHOIS Verification:** Flags newly registered domains (< 30 days) and grants trust to established domains (> 2 years).
- **DNS & SSL Inspection:** Verifies DNS resolution, CA-signed TLS certificates, certificate age, and self-signed certs.
- **Keyword and Subdomain Inspection:** Detects suspicious patterns such as `login`, `verify`, `secure`, `banking`, and deep subdomain nesting.
- **Shannon Entropy Analysis:** Identifies high-entropy domains indicative of Domain Generation Algorithms (DGA).
- **Typosquatting, Homoglyph & Visual Brand Cloning:** Uses fuzzy matching (`rapidfuzz`), Punycode/Cyrillic homoglyph normalization, and favicon MurmurHash3 (`mmh3`) comparison to detect brand impersonation.

### 3. Threat Intelligence & Export
- **VirusTotal, URLhaus & AbuseIPDB:** Queries external threat intelligence and IP reputation feeds.
- **STIX 2.1 Export:** Generates standardized STIX 2.1 JSON bundles (`/scan/stix`) for SIEM/SOAR integration.
- **PDF Threat Reports:** Exports executive threat intelligence reports (`/export/pdf`) using `fpdf2`.

### 4. Risk Scoring and Classification
Combines ML predictions with heuristic and threat-intel penalties to classify targets as:
- **Benign** (`< 0.3`)
- **Suspicious** (`0.3 – 0.69`)
- **Malicious** (`>= 0.7`)

### 5. Interactive Dashboard
- Redirect chain tracing & Network IOCs (IP, ASN/GeoIP, SSL, AbuseIPDB)
- QR Code (Quishing) drag-and-drop scanner
- Email social engineering & prompt-injection analyzer
- Persistent SQLite scan history with user feedback (`true_positive` / `false_positive`) and analytics
- One-click PDF & STIX 2.1 report downloads

### 6. Modern Threat Landscape Defense (Zero-Trust & Multi-Modal)
- **Zero-Trust Architecture Assessment:** Evaluates every target on a 0–100 Trust Index across four 25-point pillars (*Identity & Domain*, *Cryptographic Assurance*, *Infrastructure Hygiene*, and *Content Integrity*) with postures (`TRUSTED`, `VERIFY FIRST`, `CONDITIONAL / HIGH RISK`, `DENY / UNTRUSTED`).
- **Quishing (QR Code Phishing) Detection:** Decodes uploaded QR code images with OpenCV (`cv2.QRCodeDetector`), flagging `is_quishing` attack vectors and URL shortener evasion (`bit.ly`, `qrco.de`, etc.).
- **AiTM & MFA Bypass Kit Detection:** Inspects redirect chains and HTML payloads for Adversary-in-the-Middle phishing kits (`Evilginx`, `Tycoon`, `Muraena`, `Greatness`, `Storm-1167`, `Phishlets`), Browser-in-the-Browser (BiTB) full-screen iframes, heavy JS obfuscation, and external password form actions.
- **Adversarial Prompt Injection Detection:** Scans email text and web page payloads for prompt injection patterns targeting AI assistants and automated security pipelines.
- **GenAI & Deepfake Impersonation Advisory:** Automatically surfaces strategic advisories when brand typosquatting, visual cloning, or email brand impersonation is detected.

## Tech Stack

| Component | Technologies |
|---|---|
| Backend | Python 3.10+, FastAPI, Uvicorn |
| Frontend | HTML5, Tailwind CSS, Vanilla JavaScript |
| Database | SQLite (WAL mode) |
| Rate Limiting | SlowAPI |
| Machine Learning | Hugging Face Inference API |
| Threat Intelligence | VirusTotal, URLhaus, AbuseIPDB |
| PDF / QR / Parsing | fpdf2, OpenCV (`opencv-python-headless`), Pillow, BeautifulSoup4 |
| Testing & CI | Pytest, FastAPI TestClient (`httpx`), GitHub Actions |
| Deployment | Docker, Docker Compose, Render / HF Spaces, Vercel |

## Getting Started (Local Development)

### Prerequisites
1. Python 3.10 or later.
2. *(Optional)* VirusTotal API key — [Get a free API key](https://www.virustotal.com/).
3. *(Optional)* Hugging Face access token — [Generate a token](https://huggingface.co/settings/tokens).
4. *(Optional)* AbuseIPDB API key — [Get a free API key](https://www.abuseipdb.com/).

### Step 1: Clone the Repository
```bash
git clone https://github.com/Pa01-Kumar/phishing-url-sentinel.git
cd phishing-url-sentinel
```

### Step 2: Set Up the Backend
Create and activate a virtual environment from the repository root (or inside `backend/`):

```bash
python -m venv backend/.venv
```

**Windows (PowerShell):**
```powershell
.\backend\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```bash
source backend/.venv/bin/activate
```

Install runtime dependencies:
```bash
pip install -r requirements.txt
```

#### Configure Environment Variables
Create a `.env` file inside the `backend/` directory:
```dotenv
VIRUSTOTAL_API_KEY=your_virustotal_key_here
HF_TOKEN=hf_your_huggingface_token_here
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
```

**Security:** Never commit your `.env` file or expose API keys in source code.

#### Start the Backend Server
You can start FastAPI either from the repository root or from `backend/`:

From root:
```bash
uvicorn backend.main:app --reload --port 8000
```

Or from `backend/`:
```bash
cd backend
uvicorn main:app --reload --port 8000
```

### Step 3: Start the Frontend
In a separate terminal from the repository root:
```bash
python -m http.server 8080 --directory frontend
```
Open [http://localhost:8080](http://localhost:8080) in your browser.

## Running with Docker

### Option A: Docker Compose (Backend + Nginx Frontend)
```bash
docker compose up --build
```
- Backend API: [http://localhost:8000](http://localhost:8000)
- Frontend UI: [http://localhost:8080](http://localhost:8080)

### Option B: Standalone Root Container (Render / Hugging Face Spaces)
```bash
docker build -t phishing-url-sentinel .
docker run -p 7860:7860 --env-file backend/.env phishing-url-sentinel
```

## Automated Testing & CI

Install test dependencies and run the full `pytest` suite from the repository root:

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest -v
```

The test suite (`tests/`) covers:
- **URL Validation & API Endpoints:** Valid/invalid/empty/malformed/oversized inputs, CORS headers, and SlowAPI rate limiting (`429`).
- **SSRF & Redirect Protection:** Blocks localhost, private/loopback/link-local/metadata IPs, integer/hex IP encodings, DNS-rebinding to private IPs, and redirect-based SSRF bypasses.
- **Detection Engine:** Legitimate domains, typosquatting, punycode/homoglyphs, IP URLs, AiTM kits, BiTB iframes, credential harvesting forms, ML API fallback/timeout handling, and threat-intel error handling.
- **QR & Email Scanning:** Valid QR decoding, invalid/oversized/non-URL images, phishing emails, brand impersonation, and prompt injection detection.
- **Database, PDF & STIX 2.1:** SQLite CRUD/analytics, STIX 2.1 bundle schema, and PDF generation with long URLs and Unicode characters.

GitHub Actions automatically runs `pytest -v` on every push and pull request to `main` via `.github/workflows/ci.yml`.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Health check |
| `POST` | `/scan` | Analyze a URL and save result to history |
| `POST` | `/scan/stix` | Analyze a URL and return a STIX 2.1 bundle |
| `POST` | `/scan_qr` | Decode a QR code image and scan the embedded URL |
| `POST` | `/scan_email` | Analyze email text for phishing, brand impersonation, and prompt injection |
| `POST` | `/export/pdf` | Generate and download a PDF threat intelligence report |
| `GET` | `/history` | Retrieve recent scan history |
| `DELETE` | `/history` | Clear all scan history |
| `DELETE` | `/history/{scan_id}` | Delete a single scan record |
| `POST` | `/feedback` | Submit `true_positive` or `false_positive` feedback |
| `GET` | `/analytics` | Get aggregate scan verdict counts |

## Deployment

### Backend — Render / Docker
- **Dockerfile:** `./Dockerfile` (configured in `render.yaml`)
- **Environment Variables:** `VIRUSTOTAL_API_KEY`, `HF_TOKEN`, `ABUSEIPDB_API_KEY`, and optionally `ALLOWED_ORIGINS`.

### Frontend — Vercel
- **Root Directory:** `frontend`
- Update `SENTINEL_API_BASE` or `frontend/index.html` if pointing to a custom backend URL.

## Security Architecture
- **SSRF Protection:** Blocks non-HTTP(S) schemes, `localhost`, `.internal`/`.local` hosts, cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`), private/reserved IPv4/IPv6 ranges, integer/hex IP encodings, and HTTP/JS redirects resolving to internal networks.
- **Rate Limiting:** Enforces per-IP rate limits across scan, export, history, and feedback endpoints via SlowAPI.
- **Input Validation & Upload Limits:** Enforces Pydantic field validation (URL length `<= 2048`, email length `<= 10000`) and caps QR image uploads at 10 MB.
- **Secret Management:** API keys are loaded from environment variables and excluded from version control.

## Project Structure

```text
phishing-url-sentinel/
├── .github/
│   └── workflows/
│       └── ci.yml
├── backend/
│   ├── __init__.py
│   ├── Dockerfile
│   ├── brand_hashes.json
│   ├── database.py
│   ├── detector.py
│   ├── generate_hashes.py
│   ├── main.py
│   ├── pdf_generator.py
│   └── requirements.txt
├── frontend/
│   ├── globe.png
│   └── index.html
├── tests/
│   ├── conftest.py
│   ├── test_api_db_pdf_stix.py
│   ├── test_detector.py
│   ├── test_email_and_qr.py
│   └── test_ssrf_and_redirects.py
├── Dockerfile
├── docker-compose.yml
├── render.yaml
├── requirements.txt
├── requirements-dev.txt
├── .gitignore
└── README.md
```

## Contributing
1. Fork the repository.
2. Create a new branch for your changes.
3. Run `pytest -v` to ensure all tests pass.
4. Commit your changes and open a pull request.

## License
A license has not yet been specified. Add a `LICENSE` file to clarify the terms under which this project may be used, modified, and distributed.
