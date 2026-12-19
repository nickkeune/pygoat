FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN addgroup -S app && adduser -S -G app app

COPY --chown=app:app . .

USER app

EXPOSE 5010

CMD ["flask", "run", "--host=0.0.0.0", "--port=5010"]
