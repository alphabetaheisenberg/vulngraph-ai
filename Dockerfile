FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alembic.ini .
COPY migrations migrations
COPY fixtures fixtures
COPY vulngraph vulngraph
RUN useradd --system --uid 10001 app
USER app
CMD ["uvicorn", "vulngraph.api:app", "--host", "0.0.0.0", "--port", "8000"]
