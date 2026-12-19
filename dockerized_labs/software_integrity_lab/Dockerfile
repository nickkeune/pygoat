FROM python:3.9-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN adduser -D -u 1000 app && chown -R app:app /app
USER 1000

EXPOSE 5011

CMD ["python", "app.py"]
