# Sentinel — HID Attack Detection Framework

```
███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║
╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║
███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗
╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
```

**Host-side detection system for unauthorized HID (Human Interface Device) injection attacks**, specifically targeting ESP32-based attack hardware like ZeroTrace.

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        USB / HID Event                          │
└──────────────┬──────────────────────────────────────────────────┘
               │
    ┌──────────▼──────────┐
    │   Hardware Watcher  │  Registry (USBSTOR/USB) polling
    │   VID:PID analysis  │  ESP32 vendor prefix detection
    └──────────┬──────────┘
               │ Alert
    ┌──────────▼──────────┐
    │ Behavioral Analyzer │  Keystroke timing analysis
    │   WPM / burst / rep │  Inter-key delta statistics
    └──────────┬──────────┘
               │ Alert
    ┌──────────▼──────────┐
    │  Process Sentinel   │  WMI process creation events
    │   parent→child map  │  Shell-spawn heuristics
    └──────────┬──────────┘
               │ Alert
    ┌──────────▼──────────┐
    │    Alert Engine      │  Threat scoring + dedup + rate limit
    └──────┬───────┬──────┘
           │       │
    ┌──────▼──┐  ┌─▼───────────┐
    │  Logs   │  │  Forensic   │  Registry + Prefetch + Temp
    │ (JSONL) │  │  Snapshot   │  + Process table + Network
    └─────────┘  └─────────────┘
```

## Quick Start

### Prerequisites

- **Windows 10/11** (registry, WMI, and Prefetch paths are Windows-specific)
- **Python 3.10+**

### Installation

```powershell
cd "CFI TAE"
pip install -r requirements.txt
```

### Run

```powershell
# Start Sentinel (foreground, Ctrl+C to stop)
python -m sentinel

# Health check
python -m sentinel --status

# Version
python -m sentinel --version
```

## Project Structure

```
sentinel/
├── __init__.py              # Package metadata
├── __main__.py              # CLI entry point
├── config.py                # Centralised configuration (all tunables)
├── orchestrator.py          # Lifecycle manager
├── core/
│   └── __init__.py          # BaseDetector, Alert, Severity
├── detectors/
│   ├── __init__.py
│   ├── hardware_watcher.py  # USB registry + VID:PID monitoring
│   ├── behavioral_analyzer.py  # Keystroke anomaly detection
│   └── process_sentinel.py  # Suspicious shell-spawn detection
├── engine/
│   ├── __init__.py
│   └── alert_engine.py      # Alert processing pipeline
└── forensics/
    ├── __init__.py
    └── snapshot.py           # Automated system-state capture
```

## Detection Modules

### 1. Hardware Watcher
- Polls `HKLM\SYSTEM\CurrentControlSet\Enum\USB` and `USBSTOR` registry keys
- Flags devices with unknown VID:PID pairs
- **CRITICAL** alert for Espressif (ESP32), CH340, CP210x vendor prefixes
- Maintains a baseline diff to alert only on *new* device insertions

### 2. Behavioral Analyzer
- Hooks keyboard via `pynput` (no admin required)
- Computes inter-keystroke deltas over a sliding window
- **Detects:**
  - Impossible typing speed (>200 WPM / <25ms avg delta)
  - Robotic key repeats (≥15 consecutive identical keys)
  - Burst injection (5× rate spike after silence)
- Privacy-preserving: stores key *categories*, never actual characters

### 3. Process Sentinel
- Subscribes to `Win32_ProcessStartTrace` via WMI (falls back to `psutil` polling)
- Monitors for `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe`, etc.
- Flags suspicious parent→child relationships (e.g., `explorer.exe` → `powershell.exe`)
- Detects rapid shell chaining (≥3 shells in <5s)
- Scans command lines for payload indicators (`-EncodedCommand`, download cradles, etc.)

### 4. Forensic Snapshot Engine
Triggered automatically when an alert exceeds the severity threshold (default: 60/100).

**Captures:**
| Artefact | Details |
|----------|---------|
| Registry | USBSTOR, USB enum, Run/RunOnce keys |
| Prefetch | Directory listing with timestamps |
| %TEMP% | Files modified in the last 5 minutes |
| Processes | Full process table with cmdline + parent PID |
| Network | Active TCP/UDP connections |

Artefacts are bundled into a timestamped `.zip` under `~/.sentinel/snapshots/`.

## Configuration

All tunables are in `sentinel/config.py` as frozen dataclasses:

| Config Class | Key Settings |
|---|---|
| `HardwareWatcherConfig` | `poll_interval_s`, `known_vid_pids`, `suspicious_vid_prefixes` |
| `BehavioralAnalyzerConfig` | `min_human_delta_ms`, `max_human_wpm`, `window_size`, `repeat_threshold` |
| `ProcessSentinelConfig` | `target_processes`, `suspicious_parents`, `poll_interval_s` |
| `ForensicConfig` | `snapshot_dir`, `max_archive_bytes`, `registry_hives` |
| `AlertConfig` | `snapshot_threshold`, `dedup_window_s`, `max_alerts_per_minute` |

## Extending Sentinel

The framework is designed for modularity. To add a new detector:

1. Create a class in `sentinel/detectors/` that extends `BaseDetector`
2. Implement `_run_loop()` — check `self._should_stop()` periodically
3. Call `self._emit_alert(severity, title, details)` when anomalies are detected
4. Register it in `SentinelOrchestrator.__init__()` within the `_detectors` list

```python
class MyCustomDetector(BaseDetector):
    def _run_loop(self) -> None:
        while not self._should_stop():
            # Your detection logic here
            if anomaly_detected:
                self._emit_alert(Severity.HIGH, "Custom alert", {"key": "value"})
            time.sleep(1.0)
```

## Security Design Principles

- **Least privilege** — no admin required for keyboard hooks or process monitoring
- **Defensive coding** — all OS calls wrapped in try/except; malformed data never crashes the framework
- **Privacy first** — keystroke content is never stored; only timing metadata
- **Bounded resources** — queue sizes, archive caps, and rate limits prevent runaway resource consumption
- **Clean shutdown** — cooperative cancellation via `threading.Event`; no orphan threads

## Output

- **Logs:** `~/.sentinel/logs/sentinel.log` (human-readable) + `alerts.jsonl` (machine-parseable)
- **Snapshots:** `~/.sentinel/snapshots/snapshot_<source>_<timestamp>.zip`
- **Desktop:** Windows toast notification + audible beep on alert

---

*Built as a defence-in-depth countermeasure for the ZeroTrace ESP32 HID attack framework.*
