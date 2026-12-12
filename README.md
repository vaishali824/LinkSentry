# LinkSentry

LinkSentry is a local-first, URL-only phishing research demo. It analyzes lexical
features of submitted text and does not fetch the URL, resolve DNS, follow
redirects, or send URL data over the network.

## Requirements

- Windows
- Python 3.14 (the repository was validated with Python 3.14.2)
- The raw data and candidate model artifacts remain local to this checkout

## Setup

Run all commands in PowerShell from the repository root:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
```

If PowerShell blocks activation, use:

```powershell
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Run

```powershell
.venv\Scripts\python.exe run.py
```

Open <http://127.0.0.1:5000>. The server binds only to the local machine.

## Public deployment

The repository includes a Render deployment blueprint in `render.yaml`.

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/vaishali824/LinkSentry)

1. Open https://dashboard.render.com
2. Choose **New > Blueprint**
3. Connect `vaishali824/LinkSentry`
4. Apply the blueprint
5. Render will provide a public `*.onrender.com` URL

The deployed service starts with Gunicorn and binds to the platform-provided port.

## Verify

```powershell
.venv\Scripts\python.exe -m scripts.verify_frozen_split
.venv\Scripts\python.exe -m scripts.verify_feature_table
.venv\Scripts\python.exe -m scripts.verify_neutralized_feature_table
.venv\Scripts\python.exe -m pytest -q -v
```

## Input policy

- Accept only explicit `http://` or `https://` URLs.
- Reject credentials, control characters, whitespace, unsupported schemes, malformed
  ports, ambiguous authority forms, and URLs over 2048 characters.
- Submitted URLs are rendered as inert escaped text, never as links.

## Model status

The repository contains candidate model artifacts only. The Flask MVP currently
uses the validation-selected `hist_gradient_boosting` candidate and its
validation threshold reported in `reports/model_results_validation.json`.
The sealed TEST split remains untouched and has no test predictions.

No model output is a guarantee. URL-only analysis can miss phishing and can
produce false positives. The UI separates deterministic observed indicators from
the model estimate and discloses the model as unavailable if artifact loading
fails.
