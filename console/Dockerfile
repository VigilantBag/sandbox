# Sandbox Console (web app) and its Docker gate share this image; Python standard library only.
FROM python:3.12-slim
RUN mkdir -p /requests /release /run/gate /data /rules && chown 100:101 /requests /release /data /rules && chmod 0777 /run/gate
COPY app.py gate.py telemetry.py hashes.py wsfiles.py rules.py /app/
COPY static/ /app/static/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
USER 100:101
CMD ["python", "-I", "/app/app.py"]
