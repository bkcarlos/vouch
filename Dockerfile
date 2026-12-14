# Stage 1: Build Vue 3 frontend
FROM node:22-alpine AS web-builder
RUN corepack enable
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml* ./
RUN pnpm install --frozen-lockfile || pnpm install
COPY web/ ./
RUN pnpm build

# Stage 2: Build single Go binary with embedded frontend
FROM golang:1.25-alpine AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-builder /src/web/dist ./web/dist
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/vouch ./cmd/vouch

# Stage 3: Minimal runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 vouch
USER vouch
WORKDIR /app
COPY --from=go-builder /out/vouch /usr/local/bin/vouch
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vouch"]
