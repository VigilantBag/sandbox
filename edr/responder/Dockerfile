FROM alpine:3.22
RUN apk add --no-cache jq curl
COPY responder.sh /usr/local/bin/edr-responder
RUN chmod 0755 /usr/local/bin/edr-responder
ENTRYPOINT ["/usr/local/bin/edr-responder"]
