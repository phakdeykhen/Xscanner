# Xscanner: every scanner in one image, driven by one CLI.
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip ca-certificates \
        nmap masscan ffuf nuclei gobuster dirb dirbuster dirsearch \
        nikto sqlmap wpscan gvm-tools \
    && rm -rf /var/lib/apt/lists/*

# Pre-fetch nuclei templates so the first scan does not wait for them.
RUN nuclei -update-templates -silent || true

WORKDIR /opt/xscanner
COPY pyproject.toml ./
COPY xscanner ./xscanner
RUN pip install --no-cache-dir --break-system-packages .

WORKDIR /work
ENTRYPOINT ["xscanner"]
CMD ["--help"]
