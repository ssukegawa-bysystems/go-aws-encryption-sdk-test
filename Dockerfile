FROM golang:1.24-bookworm

WORKDIR /work

RUN apt-get update && apt-get install -y \
    ca-certificates \
    git \
    less \
    vim \
    jq \
    awscli \
 && rm -rf /var/lib/apt/lists/*

ENV CGO_ENABLED=0
ENV AWS_REGION=ap-northeast-1

CMD ["bash"]