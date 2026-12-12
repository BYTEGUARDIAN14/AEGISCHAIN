FROM python:3.11-slim

RUN useradd --create-home --uid 65532 aegis
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=65532:65532 . .

USER 65532:65532
EXPOSE 8088

CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8088"]
