# AAOIFI Shariah Compliance Engine (aaoifi-shariah-compliance-engine)

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![UI: PyQt6](https://img.shields.io/badge/UI-PyQt6-blue.svg)](https://pypi.org/project/PyQt6/)
[![Security: OWASP ASVS Hardened](https://img.shields.io/badge/Security-OWASP_ASVS_Hardened-green.svg)](#security-hardening-owasp-asvs)

A secure, enterprise-grade, trilingual compliance verification engine designed for auditing financial contracts against official AAOIFI (Accounting and Auditing Organization for Islamic Financial Institutions) standards.

Powered by a hybrid deterministic-classifier architecture utilizing ONNX Machine Learning Models, this system automates risk assessment, identifies violations, suggests remediation steps, and synchronizes document views across Turkish, English, and Arabic locales.

---

## Key Features

*   **Trilingual Engine**: Full native parsing and analysis in Turkish, English, and Arabic (العربية).
*   **GAT ONNX Classifier**: Classifies contracts and gauges compliance risks with real-time confidence scores using an optimized Graph Attention Network model.
*   **Deterministic Rulesets**: 12 fully mapped and audited Islamic financial standards including:
    *   *Sarf (Standard 1)*, *Vedia (Standard 5)*, *Murabaha (Standard 8)*, *Ijarah (Standard 9)*, *Salam (Standard 10)*, *Istisna (Standard 11)*, *Musharaka (Standard 12)*, *Mudarabah (Standard 13)*, *Sukuk (Standard 17)*, *Karz (Standard 19)*, and *Takaful (Standard 26)*.
*   **Dynamic Page Alignment**: Automatically links detected contract violations to the exact page range inside the Arabic, English, and Turkish AAOIFI PDF documents that you supply locally (see [Intellectual Property](#intellectual-property--copyright-disclaimer)).
*   **OWASP ASVS Hardened Core**: Implements rigorous security sanitization preventing:
    *   Null Byte Injection (`\x00`)
    *   Directory Traversal / Path Injection
    *   File Upload Spoofing / Extension Bypass
    *   ReDoS (Regular Expression Denial of Service)
*   **Enterprise UI Dashboard**: Built on PyQt6 with a dark-mode palette, risk level gauges, interactive compliance heatmaps, and an embedded PDF viewer utilizing Chromium-backed QWebEngine.

---

## System Architecture

```mermaid
graph TD
    A[Contract Input / File Upload] --> B[OWASP ASVS Sanitizer]
    B --> C{Security Valid?}
    C -->|No| D[Raise ValueError / Block Execution]
    C -->|Yes| E[Trilingual Compliance Engine]
    E --> F[Hybrid Classifier]
    F --> G[Deterministic Shariah Rulesets]
    F --> H[ONNX Risk Evaluation]
    G --> I[Trilingual Page Matrix Mapper]
    H --> I
    I --> J[PyQt6 Premium Interface]
    J --> K[Embedded Chromium PDF Viewer]
    J --> L[Risk Telemetry & Heatmap Dashboard]
```

---

## Security Hardening (OWASP ASVS)

To meet the highest safety standards of banking software (OWASP Application Security Verification Standard), this project has implemented several defense-in-depth mechanisms:

1.  **Input Sanitation**: Evaluates raw inputs, blocking scripts, invalid HTML tags, and truncating texts at 250,000 characters to prevent ReDoS.
2.  **Null Byte Check**: Completely filters `\x00` characters to prevent file poisoning.
3.  **Strict Path & Extension Whitelisting**: Resolves file access attempts to secure paths only. Uploads require matching file headers/magic signatures for approved formats (`.pdf`, `.docx`, `.txt`, `.md`).
4.  **Secure WebEngine Environment**: Disables remote URL access from local file contexts in QWebEngine and restricts clipboard scripts.

---

## Quick Start

### Prerequisites
*   Python 3.10 or higher
*   PyQt6
*   ONNX Runtime

### Installation
1.  Clone the repository:
    ```bash
    git clone https://github.com/mahmut808/aaoifi-shariah-compliance-engine.git
    cd aaoifi-shariah-compliance-engine
    ```
2.  Install dependencies:
    ```bash
    pip install -r requirements.txt
    ```
3.  Obtain the AAOIFI standards documents from AAOIFI and place them in the project root (see [Intellectual Property](#intellectual-property--copyright-disclaimer)).
4.  Run the application:
    ```bash
    python3 app_main.py
    ```

## Intellectual Property & Copyright Disclaimer

*   **AAOIFI standards are not distributed with this repository.** The Arabic, English, and Turkish AAOIFI Shariah standards are copyrighted publications of AAOIFI. They are not included here, and the repository's license does **not** cover them. You must obtain them from AAOIFI (or another authorized source) and ensure you hold the rights or licenses required for your use and any production deployment.
*   **Where to put them:** keep the PDF files locally in the project root. The embedded viewer looks for these file names:
    *   `Faizsiz Finans Standartları AAOIFI (Güncellenmiş Versiyon).pdf` (Turkish)
    *   `Shariaa-Standards-ENG.pdf` (English)
    *   `723607313-معايير-الأيوفي-الشرعية-النسخة-العربية-2017.pdf` (Arabic)

    If a file is missing, the viewer shows a notice and the rest of the application keeps working. `*.pdf` is listed in `.gitignore` so these files are not committed by accident.
*   All brand names, trademarks, and copyright assets related to AAOIFI standards are the sole property of **AAOIFI (Accounting and Auditing Organization for Islamic Financial Institutions)**. This repository does not claim any ownership over the original text of the standards.
*   This software is an analysis aid. It is not a fatwa, a Shariah board ruling, or professional advice. Compliance decisions remain the responsibility of qualified Shariah scholars and your institution.

---

## License

Copyright (C) 2026 mahmut808.

This project is free software licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0-only)**. See [`LICENSE`](LICENSE).

In short: you may use, study, modify, and redistribute the software. If you distribute it, **or let others interact with a modified version over a network** (for example as a hosted service), you must make the corresponding source code of your version available under the same license (AGPLv3, section 13). The software is provided "as is", without warranty. The AAOIFI standards documents are not covered by this license.

## Contributing

Contributions are welcome. Every commit must be signed off under the [Developer Certificate of Origin](DCO) (`git commit -s`). See [`CONTRIBUTING.md`](CONTRIBUTING.md).
