# Illustrative only: outdated base image used to produce sample Trivy output
FROM python:3.9-slim-bullseye
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app.py .
CMD ["python", "app.py"]
