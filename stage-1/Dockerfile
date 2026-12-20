FROM python:3.12-slim
WORKDIR /app
ENV PORT=8080 EXPOSURE_DB=/data/exposure.sqlite3 PYTHONDONTWRITEBYTECODE=1
COPY model.py server.py ./
EXPOSE 8080
CMD ["python", "server.py"]
