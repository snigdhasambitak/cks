FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/stock-api ./cmd/stock-api

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/stock-api /stock-api
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/stock-api"]
