FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY cybersoc /app/cybersoc
COPY railway_demo.py /app/railway_demo.py
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin demo
USER 10001
EXPOSE 8080
CMD ["python", "railway_demo.py"]
