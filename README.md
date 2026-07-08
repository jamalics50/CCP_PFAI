Role: Expert Python Developer & CLI UX Designer
Task: Upgrade the existing Cybersecurity SIEM CLI application to be highly dynamic, interactive, and visually stunning using the `rich` Python library.

Context:
The current application works perfectly and handles the OOP logic, log streaming, and data validation flawlessly. Do NOT break the underlying logic, validation loops, or the backend data/predictor modules. Your goal is strictly to overhaul the terminal presentation layer to make it look like a premium, modern security tool.

Requirements:
1. Dependencies: Add `rich` to the `requirements.txt` and use it for all terminal text rendering.
2. Main Menu: Replace the plain text ASCII menu with a `rich.panel.Panel`. Use clean, structured borders and a cyber-themed color palette (cyan, deep blue, bright white). 
3. Live Streaming ([1] Stream): Instead of printing static lines sequentially, use `rich.live.Live` combined with `rich.table.Table` to create a dynamic, self-updating grid where new logs flash into existence. Color-code the rows based on severity (e.g., bold red for Critical/Failures, green for Success, yellow for Anomalies).
4. Metrics Dashboard ([3] Metrics): Use `rich.layout.Layout` or multiple `rich.panel.Panel` objects to create a side-by-side dashboard right in the terminal. Show total KPI numbers in one section, and a styled table of top-offending IPs in another.
5. Interactive Prompts: Upgrade the manual log entry ([2] Manual) using `rich.prompt.Prompt`. Ensure the error handling (like the IPv4 validation) flashes red warning text without breaking the visual layout.

Output:
Provide the fully updated `app.py` (or the main CLI runner file) implementing these `rich` UI features, ensuring it seamlessly connects to the existing backend classes.# AI-Powered Cyber Threat Detection and Security Analytics System

> **Production-grade CLI SIEM** — A fully self-contained, interactive terminal application that simulates a professional Security Information and Event Management (SIEM) system.

---

## Features

| Feature | Description |
|---|---|
| **Real-Time Log Streaming** | Simulate ingestion of security events with live alert detection |
| **Manual Log Entry** | Validated interactive CLI prompts with retry logic |
| **Analytics Dashboard** | Tabular views of top IPs, users, event frequencies, risk distribution |
| **Predictive Forecasting** | EWMA-smoothed trend analysis with STABLE / ELEVATED / CRITICAL posture |
| **Audit Report Export** | Full text-based security report written to disk |
| **60+ Synthetic Logs** | Baseline dataset with normal traffic, brute-force, malware, and exfiltration scenarios |

---

## Architecture

```
cyber_threat_system/
├── __init__.py          Package root & public API exports
├── models.py            SecurityLog – immutable, validated dataclass
├── data_manager.py      ThreatDataManager – in-memory state machine with O(1) indexes
├── alerts.py            AlertGenerator – rule & pattern matching engine
├── analytics.py         PredictiveAnalyzer – EWMA + weighted regression forecasting
├── simulation.py        Synthetic dataset generator (60+ realistic log entries)
└── dashboard.py         CLIConsoleDashboard – full interactive menu loop

main.py                  Application entry point (argparse, logging setup)
tests/
├── test_models.py
├── test_data_manager.py
├── test_alerts.py
└── test_analytics.py
```

---

## Quick Start

### Prerequisites

- Python 3.10+
- No third-party packages required (pure stdlib)

### Run the application

```bash
python main.py
```

### Optional flags

```bash
python main.py --help

Options:
  --log-level {DEBUG,INFO,WARNING,ERROR}
                        Logging verbosity (default: WARNING)
  --capacity N          Max in-memory log capacity (default: 10000)
  --stream-batch N      Logs emitted per stream tick (default: 5)
  --tick SECONDS        Pause between stream ticks (default: 0.8)
  --no-baseline         Skip automatic baseline dataset ingestion
```

### Example with debug logging

```bash
python main.py --log-level DEBUG --tick 0.3
```

---

## Menu Commands

```
[1] Stream   │  Start Simulated Real-Time Log Ingestion Stream
[2] Manual   │  Manually Ingest Single Log Entry
[3] Metrics  │  View Global Security Analytics Dashboard
[4] Predict  │  Run Statistical Threat Forecasting Engine
[5] Export   │  Generate Comprehensive Security Audit Report
[0] Exit     │  Terminate System
```

---

## Detection Rules

| Rule | Trigger Condition | Severity |
|---|---|---|
| **Brute Force – IP** | ≥ 5 `LOGIN_FAIL` from same source IP | HIGH / CRITICAL |
| **Brute Force – User** | ≥ 5 `LOGIN_FAIL` for same user ID | HIGH / CRITICAL |
| **Malware Detected** | Any `MALWARE_SPOTTED` event | MEDIUM / HIGH / CRITICAL |
| **Malware Outbreak Spike** | ≥ 3 `MALWARE_SPOTTED` events globally | CRITICAL |
| **Data Exfiltration** | `TRAFFIC_ANOMALY` with payload > 500 KB | CRITICAL |

---

## Predictive Forecasting

The `PredictiveAnalyzer` implements a three-stage pipeline:

1. **Window Partitioning** — Splits the log timeline into configurable fixed-width windows (default: 10 min) and counts high-risk events per window.
2. **EWMA Smoothing** — Applies exponentially-weighted moving average (α = 0.4) to reduce noise in the threat count series.
3. **Weighted Linear Regression** — Extrapolates the next-window threat count using position-weighted least squares, biasing toward recent trends.

### Posture Classification

| Posture | Condition |
|---|---|
| `STABLE` | Predicted < 5 threats **and** growth < 20% |
| `ELEVATED` | Predicted ≥ 5 threats **or** growth ≥ 20% |
| `CRITICAL` | Predicted ≥ 10 threats **or** growth ≥ 50% |

### ML Extension Hook

To replace the statistical model with a scikit-learn estimator, simply override `PredictiveAnalyzer._extrapolate()` in a subclass:

```python
from sklearn.linear_model import Ridge
from cyber_threat_system.analytics import PredictiveAnalyzer

class MLAnalyzer(PredictiveAnalyzer):
    def _extrapolate(self, ewma):
        X = [[i] for i in range(len(ewma))]
        y = ewma
        model = Ridge().fit(X, y)
        return float(model.predict([[len(ewma)]])[0])
```

---

## Running Tests

```bash
pip install pytest pytest-cov
pytest --cov=cyber_threat_system tests/
```

---

## Data Model

```python
@dataclass(frozen=True)
class SecurityLog:
    timestamp:        datetime   # UTC event time
    source_ip:        str        # Validated IPv4 (A.B.C.D)
    event_type:       str        # LOGIN_FAIL | LOGIN_SUCCESS | MALWARE_SPOTTED | TRAFFIC_ANOMALY
    user_id:          str        # Non-empty username / service account
    destination_port: int        # 0–65535
    payload_size_kb:  float      # >= 0.0
    risk_score:       float      # 0.0–10.0
```

---

## Code Quality Standards

- ✅ PEP 8 compliant (enforced via `ruff`)
- ✅ Full type hints on all public APIs (`mypy --strict` clean)
- ✅ Comprehensive docstrings (Google-style)
- ✅ Structured `logging` throughout all subsystems
- ✅ No third-party runtime dependencies
- ✅ Pure stdlib — runs anywhere Python 3.10+ is installed
