FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /tripwire .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /tripwire /usr/local/bin/tripwire
# Numeric so that Kubernetes can enforce runAsNonRoot.
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["tripwire"]
