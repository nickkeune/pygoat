FROM python:3.12-alpine

WORKDIR /app

RUN addgroup -S -g 10001 app && adduser -S -u 10001 -G app app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy app files
COPY . .

USER 10001:10001

# Expose port
EXPOSE 5006

# Command to run app
CMD ["flask", "run", "--host=0.0.0.0", "--port=5006"]
