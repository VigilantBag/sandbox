FROM python:3.12-slim
RUN pip install --no-cache-dir "fastmcp==4.1.6" "pyjwt[crypto]>=2.10,<3" httpx uvicorn \
 && useradd --system --uid 10001 --no-create-home mcp
COPY server.py /app/server.py
USER mcp
WORKDIR /app
ENTRYPOINT ["python", "-I", "/app/server.py"]
