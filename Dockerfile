FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
WORKDIR /workspace

RUN apt-get update && apt-get install -y \
    python3 python3-pip python3-venv \
    curl wget git unzip tar \
    && rm -rf /var/lib/apt/lists/*

# Cài đặt CodeQL CLI Bundle (phiên bản ghim + kiểm tra SHA-256)
COPY scripts/install_codeql.sh /tmp/install_codeql.sh
RUN bash /tmp/install_codeql.sh /opt && rm -f /tmp/install_codeql.sh

ENV PATH="/opt/codeql:${PATH}"

COPY requirements.txt .
RUN pip3 install --no-cache-dir --upgrade pip && \
    pip3 install --no-cache-dir -r requirements.txt

COPY . .

CMD ["bash", "scripts/verify_env.sh"]
