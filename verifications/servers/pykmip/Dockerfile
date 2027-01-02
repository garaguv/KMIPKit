# The server of PyKMIP from PyPI, for the verification battery (README.md here).
FROM python:3.12-slim
RUN pip install --no-cache-dir --only-binary :all: PyKMIP==0.11.0 \
    && useradd --uid 1000 kmip && mkdir /data && chown kmip /data
USER kmip
CMD ["pykmip-server", "-f", "/etc/pykmip/server.conf", "-l", "/data/server.log"]
