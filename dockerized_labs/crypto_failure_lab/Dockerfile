FROM python:3.9-alpine

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 5000
CMD ["sh", "-c", "export FLASK_SECRET_KEY=\"${FLASK_SECRET_KEY:-$(python -c 'import secrets; print(secrets.token_hex(32))')}\" && exec python app.py"]
