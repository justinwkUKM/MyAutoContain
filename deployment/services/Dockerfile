FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY *.py /app/

RUN useradd -r -u 10001 vela && chown -R vela:vela /app
USER vela

EXPOSE 8080
CMD ["python3", "backends.py"]
