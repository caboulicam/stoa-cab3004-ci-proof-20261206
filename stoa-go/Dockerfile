FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# Preserve the project distribution notices in the runtime image.
COPY LICENSE NOTICE /usr/share/licenses/stoa/

RUN apk add --no-cache ca-certificates

COPY stoactl /usr/local/bin/stoactl

ENTRYPOINT ["/usr/local/bin/stoactl"]
