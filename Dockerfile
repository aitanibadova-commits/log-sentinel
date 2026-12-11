FROM python:3.12-alpine
WORKDIR /app
COPY pyproject.toml README.md ./
COPY sentinel ./sentinel
RUN pip install --no-cache-dir .
ENTRYPOINT ["sentinel"]
# docker run --rm -v /var/log:/logs:ro log-sentinel analyze /logs/auth.log
