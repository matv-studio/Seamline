# Seamline organization server in a container (D-63).
#   docker build -f deploy/Dockerfile -t seamline-server .
#   docker run --rm -v seamline:/data seamline-server init --data /data --org "Example Studio"
#   docker run -d --name seamline -p 8443:8443 -v seamline:/data --restart unless-stopped seamline-server
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p seamline-server

FROM debian:bookworm-slim
RUN useradd --system --home /data seamline && mkdir /data && chown seamline /data
COPY --from=build /src/target/release/seamline-server /usr/local/bin/seamline-server
USER seamline
ENV SEAMLINE_DATA=/data
VOLUME /data
EXPOSE 8443
HEALTHCHECK CMD ["seamline-server", "status", "--data", "/data"]
ENTRYPOINT ["seamline-server"]
CMD ["run", "--data", "/data"]
