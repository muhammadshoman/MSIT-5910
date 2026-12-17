# Unit 4 & Unit 5 Prototype Demo Notes

## Environment Startup
1. Activate virtual environment in PowerShell:
   `.\.venv\Scripts\Activate.ps1`
2. Start FastAPI server:
   `uvicorn src.main:app --reload --host 127.0.0.1 --port 8000`
3. Run demo validation script in a second terminal:
   `python src\demo_runner.py`
4. Run unit tests with coverage:
   `pytest -v --cov=src`
5. Open dashboard at `http://127.0.0.1:8000/`.
