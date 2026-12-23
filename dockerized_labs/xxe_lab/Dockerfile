FROM python:3.9-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 5010

CMD ["gunicorn", "--bind", "0.0.0.0:5010", "--workers", "1", "--threads", "4", "app:app"]
