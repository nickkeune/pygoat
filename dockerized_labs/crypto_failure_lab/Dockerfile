FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && adduser -D -H -u 10001 app

COPY --chown=10001:10001 . .
USER 10001

EXPOSE 5000
CMD ["python", "app.py"]
