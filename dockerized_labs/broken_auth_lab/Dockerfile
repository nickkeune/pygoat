FROM python:3.12-alpine

WORKDIR /app

# Copy requirements first to leverage Docker cache
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application
COPY . .

# Set environment variables
ENV FLASK_APP=app.py
ENV PYTHONUNBUFFERED=1

RUN adduser -D app
USER app

# Expose port 5000
EXPOSE 5000

# Run the application
CMD ["python", "app.py"]
