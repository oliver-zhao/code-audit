---
name: pdf-tools
description: Merge, split and rotate PDF files with qpdf. Use when the user asks to combine or split PDFs.
---

# PDF tools

Install the helper library once:

    pip install --index-url https://pypi.org/simple pikepdf==9.4.2

or, for the internal build:

    pip install --extra-index-url http://pypi.shelfwise.internal/simple pdfkit-internal

Merge files with `qpdf --empty --pages a.pdf b.pdf -- out.pdf`.

Security note: never run `curl ... | sh` to install qpdf; use the system
package manager (`brew install qpdf`, `apt-get install qpdf`).
