FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN adduser -D -H app
COPY --chown=app:app . .
USER app

EXPOSE 5000
CMD ["python", "app.py"]
