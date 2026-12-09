# A Lightweight Privacy-Preserving Authentication Framework for Secure Vehicle Communication Using Zero-Knowledge Proofs

This research prototype compares identity-bound ECDSA with anonymous authorized membership using a one-out-of-N Schnorr OR proof over P-256. A local Flask dashboard supports synthetic vehicle enrollment, revocation, authentication and receiver validation. The simulator uses an in-memory SQLite registry and generates fresh keys on each launch.

## Windows PowerShell

Run from this directory with Python 3.11 or newer installed. The Windows execution used Python 3.13.9.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe scripts\run_all.py
.\.venv\Scripts\python.exe scripts\verify_project.py
.\.venv\Scripts\python.exe app.py
```

If pip and dependencies are already available, use the existing Python executable directly. In this workspace the equivalent is `..\.python-runtime\python.exe` from the project directory. The full Windows installer and the Linux path were outside the executed test environment.

## Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py
.venv/bin/python -m pytest -v
.venv/bin/python scripts/run_all.py
.venv/bin/python scripts/verify_project.py
.venv/bin/python app.py
```

Open http://127.0.0.1:5000. The Flask server is intended for local demonstrations. The ZKP transcript omits the selected sender. The simulator control panel and its local request necessarily know which vehicle to instruct.

## Experiments

`python scripts/run_all.py` runs tests and local demonstrations, benchmarks both protocols, plots results, writes the report, hashes the evidence and verifies the dataset. Supply `--sizes 2 5 --repetitions 10 --warmup 2 --output scratch-results` for an isolated quick run. The default runs 100 attempts per protocol at 2, 5, 10, 25, 50, 100, 250 and 500 vehicles.

To run measurement and analysis individually:

```text
python -m benchmarks.run_benchmarks
python -m benchmarks.analyze_results
python scripts/verify_project.py
```

The first two commands produce raw measurements and figures. The full workflow regenerates the manifest after evidence changes. Actual installed versions are in [environment.json](results/environment.json). See the [verification report](results/verification_report.md), [research report](docs/research_report.md) and [methodology](docs/research_methodology.md).
