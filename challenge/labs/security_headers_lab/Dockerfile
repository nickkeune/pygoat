FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && addgroup -S app && adduser -S -u 10001 -G app app

COPY . .

USER 10001

EXPOSE 5011

CMD ["flask", "run", "--host=0.0.0.0", "--port=5011"]
