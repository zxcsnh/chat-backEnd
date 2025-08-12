"""Minimal FastAPI application for the chat project.

Run (development auto-reload):
  uv run fastapi dev

Run (production style):
  uv run uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
  uv run python -m uvicorn main:app --reload
"""

from src.app import app

def main():
    """Convenience entrypoint: run a dev server with reload."""
    import uvicorn

    uvicorn.run("main:app", reload=True, port=8000)


if __name__ == "__main__":  # pragma: no cover
    main()
