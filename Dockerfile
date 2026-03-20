FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
COPY detlint/ detlint/

RUN pip install --no-cache-dir .

EXPOSE 8080

CMD ["uvicorn", "detlint.web:app", "--host", "0.0.0.0", "--port", "8080"]
