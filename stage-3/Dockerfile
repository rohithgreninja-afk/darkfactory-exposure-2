FROM python:3.12-slim
WORKDIR /app
ENV PORT=8080 EXPOSURE_DB=/data/exposure.sqlite3 PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir --only-binary=:all: python-sat==1.8.dev24
COPY model.py server.py versions.py dependency_plan.py bundle_search.py dashboard.html dashboard.css dashboard.js ./
EXPOSE 8080
CMD ["python", "server.py"]
