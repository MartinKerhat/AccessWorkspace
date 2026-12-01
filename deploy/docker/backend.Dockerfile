FROM golang:1.26-alpine AS build

WORKDIR /src

COPY backend/go.mod backend/go.sum ./backend/
WORKDIR /src/backend
RUN go mod download

COPY backend/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/access-workspace ./cmd/server

FROM alpine:3.24

WORKDIR /app
COPY --from=build /out/access-workspace /app/access-workspace

# The server needs no root rights: it listens on a high port and only reads
# its artifacts directory. A numeric user lets Kubernetes verify
# runAsNonRoot without an /etc/passwd entry.
USER 65532:65532

EXPOSE 8080

CMD ["/app/access-workspace"]
