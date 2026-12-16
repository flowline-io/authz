# Multi-stage build: templ generate + go build CGO_ENABLED=0 -> distroless
FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum go.work ./
COPY pkg/sdk/go.mod pkg/sdk/go.sum ./pkg/sdk/
RUN go mod download
COPY . .
RUN go run github.com/a-h/templ/cmd/templ generate
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/authz ./cmd/authz

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/authz /authz
# authz.yaml is gitignored local config. Ship the example; override with a mount or AUTHZ_* env.
COPY docs/authz.example.yaml /authz.yaml
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/authz"]
CMD ["serve", "-c", "/authz.yaml"]
