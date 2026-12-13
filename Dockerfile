# Reproducible controller image. Built locally by the installer from a
# signature-verified release binary (Dockerfile.runtime) or from source here.
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X github.com/raynodes/raynodes/controller/server.Version=${VERSION}" -o /out/raynodes-controller ./controller/cmd/raynodes-controller

FROM scratch
COPY --from=build /out/raynodes-controller /raynodes-controller
USER 65532:65532
ENV RAYNODES_DATA=/data RAYNODES_LISTEN=0.0.0.0:8443
VOLUME /data
ENTRYPOINT ["/raynodes-controller"]
CMD ["serve"]
