FROM python:3.12-alpine

WORKDIR /app

RUN apk add --no-cache bind-tools

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip==26.3.1 && \
    pip install --no-cache-dir -r requirements.txt

COPY . .

RUN adduser -D -H -u 10001 app
USER 10001

EXPOSE 5013

CMD ["python", "app.py"]
