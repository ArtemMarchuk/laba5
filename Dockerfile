FROM python:3.12.2-slim-bookworm
WORKDIR /opt/orderapi
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ORDER_DB=/data/orders.sqlite3
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ app/
RUN mkdir -p /data
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "2", "--access-logfile", "-", "app.main:create_app()"]
