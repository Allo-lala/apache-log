FROM ubuntu:22.04

RUN apt-get update && apt-get install -y \
    grep awk sed coreutils python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY access.log /app/
# Make log file read-only from the start
RUN chmod 444 /app/access.log

# Create a non-root user for additional security
RUN useradd -m appuser
USER appuser
