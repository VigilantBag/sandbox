FROM alpine:3.22
RUN apk add --no-cache git
COPY reaper.sh /usr/local/bin/workspace-reaper
RUN chmod 0755 /usr/local/bin/workspace-reaper
RUN mkdir -p /requests && chown 100:101 /requests   # console wipe-now requests (shared volume)
USER 100:101
ENTRYPOINT ["/usr/local/bin/workspace-reaper"]
