# A FROM scratch image that holds only a static rosddns binary. `just images`
# builds the binary with cargo, then this image, and saves it as a tar for RouterOS.
#
# The binary is copied, not compiled here. To build the image yourself, first put
# the binary at dist/linux/<platform>/rosddns (amd64, arm64 or armv7), with
# `just static` or from a release. Then, for example:
#
#   docker buildx build --platform linux/arm/v7 --tag rosddns:armv7 --load .
#   docker save rosddns:armv7 --output rosddns-armv7.tar
FROM scratch
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
COPY dist/${TARGETOS}/${TARGETARCH}${TARGETVARIANT}/rosddns /bin/rosddns
# The embedded database creates its spill directory in /tmp at startup and warns
# without one. The copy creates /tmp, owned by the user below.
COPY --chown=65534:65534 <<EOF /tmp/.keep
EOF
# No root: the process only reads its configuration and opens outgoing
# connections.
USER 65534:65534
ENTRYPOINT ["/bin/rosddns"]
