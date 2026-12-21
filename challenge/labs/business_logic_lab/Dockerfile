FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN addgroup -S -g 10001 app && adduser -S -D -H -u 10001 -G app app

COPY --chown=10001:10001 . .

USER 10001

EXPOSE 5010

CMD ["flask", "run", "--host=0.0.0.0", "--port=5010"]
