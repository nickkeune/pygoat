FROM python:3.12-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN adduser -D -H app
USER app

EXPOSE 5021

CMD ["python", "app.py"]
