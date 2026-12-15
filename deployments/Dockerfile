# 多阶段构建：templ 生成 + go build CGO_ENABLED=0 -> distroless
FROM golang:1.27.4 AS build
WORKDIR /src
COPY go.mod go.sum go.work ./
COPY pkg/sdk/go.mod pkg/sdk/go.sum ./pkg/sdk/
RUN go mod download
COPY . .
RUN go run github.com/a-h/templ/cmd/templ generate
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/appcenter ./cmd/appcenter

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/appcenter /appcenter
COPY appcenter.yaml /appcenter.yaml
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/appcenter"]
CMD ["serve", "-c", "/appcenter.yaml"]
