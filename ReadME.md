# VPPA Detection Research Toolkit (MSc Dissertation)

This repository contains the code and experimental artifacts developed as part of an MSc dissertation on detecting Video Privacy Protection Act (VPPA) violations. It provides a **multi-component toolkit** for analysing web tracking behaviour, consent mechanisms, and video-related PII leakage on news and media sites.

## Project Overview

The toolkit implements a three-component detection system:

1. **Structural Violation Detection** – Analyses pre‑consent tracking behaviour and contact with known trackers.
2. **Consent Mechanism Analysis** – Scrapes and evaluates consent banners for VPPA‑relevant compliance.
3. **Video + PII Detection** – Uses browser instrumentation and login flows to detect authenticated tracking and potential VPPA violations tied to video viewing.

High‑level case study JSON artefacts and some raw result files are **not versioned** and are excluded via `.gitignore` to keep this repository focused on methods and reproducible pipelines rather than bulky data dumps.

## Project Structure

```
├── Structural Violation/
│   ├── Structural_Violation.py      # Main structural violation detector
│   ├── meta_pixel_detector.py       # Meta Pixel detection component
│   ├── requirements.txt             # Component dependencies
│   └── ReadME                       # Component documentation
│
├── Consent Mechanism/
│   ├── Banner_Scraper.py           # Consent banner detection
│   ├── LLM_Integration.py          # VPPA compliance analysis (LLM-based)
│   ├── requirements.txt            # Component dependencies
│   ├── ReadME                      # Component documentation
│   └── Generate_API_key.md         # API setup guide for LLM provider
│
├── Video + PII/
│   ├── instrument/Fingerprint.js   # Browser fingerprinting detection
│   ├── scripts/
│   │   ├── login_setup.py          # Authentication setup
│   │   └── setup_multi_login.py    # Multi-platform login automation
│   ├── requirements.txt            # Component dependencies
│   ├── ReadME                      # Component documentation
│   └── SETUP_FIRST.md              # Authentication setup guide
│
└── ReadME.md                       # This file – project overview and dissertation context
```

## Getting Started

1. **Clone the repository**
   - `git clone <this-repo-url>`
   - `cd VPPA`
2. **Install dependencies per component**
   - `cd Structural Violation && pip install -r requirements.txt`
   - `cd "../Consent Mechanism" && pip install -r requirements.txt`
   - `cd "../Video + PII" && pip install -r requirements.txt`

## Reproducibility and Data

- Core **code and analysis scripts** are included in this repository.
- Large JSON case studies, CSV outputs, and certain intermediate result files are **intentionally ignored** (see `.gitignore`) to avoid committing bulky or potentially sensitive artefacts.
- For full experimental reproduction (including large datasets or site‑specific outputs), please refer to the component‑level `ReadME` files and any supplementary material provided with the dissertation.

## Citation

If you use this toolkit or build on the methodology in academic work, please cite the associated MSc dissertation (details to be filled in with your final thesis title and institution reference).

