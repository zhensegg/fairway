FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl openssl python3 systemd sudo && rm -rf /var/lib/apt/lists/*
WORKDIR /test
COPY tests/installer.py cloud/control.py cloud/monitoring.py deploy/agent.py ./
COPY dist/ dist/
RUN mkdir -p /run/systemd/system && touch /test/installer-sandbox
CMD ["python3", "installer.py"]
