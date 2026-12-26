# LumenAid

LumenAid is a file triage tool for spotting possible steganography, where data is hidden inside another file. It compares uploads against a baseline for their file type and highlights unusual regions in a dashboard for closer inspection.

The engine looks at local entropy, byte distribution, consecutive anomalies, and file size. Each scan is a starting point for analyst review.

## Architecture

| Component | Role |
| --- | --- |
| [API](api/) | Receives uploads and serves scan results through FastAPI |
| [Python engine](engine/) | Analyzes file chunks and produces statistical signals |
| [PostgreSQL and MongoDB integration](db/) | Stores scan metadata, raw chunks, and analysis telemetry |
| [React dashboard](dashboard/) | Presents scan results with a heatmap and hex view |

[Architecture notes](ARCHITECTURE.md) · [Upstream project](https://github.com/Asad-NCS/lumenaid-Steganographic_Data_Exfiltration_Detection_Engine)

## Quick Start (Windows)

### 1. Prerequisites
- **PostgreSQL** 14+ (Port 5432)
- **MongoDB** 5+ (Port 27017)
- **Python** 3.10+
- **Node.js** 18+

### 2. Installation
Open your terminal in the project root:
```powershell
# Install Python dependencies
pip install -r requirements.txt

# Install Dashboard dependencies
cd dashboard
npm install
cd ..
```

### 3. Launching the System
> [!IMPORTANT]
> If this is your first time running the project, you **must** run `python bulk_calibrate.py` first (see section below) to initialize the detection baselines.

We provide a unified orchestrator to start the full stack (Mongo, API, and React) in one window:
```powershell
python run.py  # or 'py run.py'
```
*Press `Ctrl+C` in this window to stop all services gracefully.*

---

## Calibration & Testing
LumenAid is **calibration-dependent**. Before scanning new files, you must build a baseline:

1.  **Run Calibration**:
    ```powershell
    python bulk_calibrate.py
    ```
    This script analyzes clean samples and calculates the **3-Sigma** thresholds used for detection.

2.  **Access the Dashboard**:
    - URL: `http://localhost:3000`
    - API Documentation: `http://127.0.0.1:8000/docs`

3.  **Upload & Analyze**:
    - Use the dashboard to upload files.
    - View the **Entropy Heatmap** and **Hex Dump** for any flagged segments to inspect the suspicious data.

## Environment Variables
If your database configuration differs from the defaults, set these in your environment:
- `LUMENAID_PG_DSN`: PostgreSQL connection string (e.g., `host=localhost dbname=lumenaid user=postgres password=...`)
- `LUMENAID_MONGO_URI`: MongoDB connection URI
- `MONGOD_EXE`: Path to `mongod.exe` if not in PATH

---

## Technical Notes
- **Data Integrity**: Uses PostgreSQL RLS (Row Level Security) to ensure analysts only see their own scan results.
- **Performance**: High-speed chunking and parallel database writes allow for scanning large files in seconds.
- **Extensibility**: New file types can be added to the `file_type_registry` to extend detection capabilities.