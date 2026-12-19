FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && addgroup -S -g 10001 app \
    && adduser -S -u 10001 -G app app

COPY . .

USER 10001:10001

EXPOSE 5020

CMD ["python", "app.py"]
