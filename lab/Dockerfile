FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 make && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Makefile ./
COPY lab/ ./lab/
COPY data/ ./data/
ENV PYTHONDONTWRITEBYTECODE=1
USER node
CMD ["make", "test"]
