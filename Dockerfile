FROM golang:1.26.4-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /conntrack-agent .

FROM scratch
COPY --from=build /conntrack-agent /conntrack-agent
ENTRYPOINT ["/conntrack-agent"]
