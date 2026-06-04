# Build stage
FROM golang:1.22-alpine AS builder

WORKDIR /app

# Copiar dependencias primero (mejor cache)
COPY go.mod go.sum ./
RUN go mod download

# Copiar el resto del código
COPY . .
# Compilar binario
RUN go build -o p2p-node

# Runtime stage
FROM alpine:latest

WORKDIR /app

# Copiar binario
COPY --from=builder /app/p2p-node .
VOLUME ["/data"]

# Ejecutar
CMD ["./p2p-node"]