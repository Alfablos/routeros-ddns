# A FROM scratch image that holds only a static rosddns binary, for building
# the image without Nix. The binary is copied, not compiled, so the image
# holds the same file as the Nix image of the same architecture.
#
# Put each binary at dist/linux/<platform>/rosddns first: `just static` does
# it, or copy a downloaded release binary there. Platforms: amd64, arm64 and
# armv7. Then build one platform and save it as a tar for RouterOS, for example:
#
#   docker buildx build --platform linux/arm/v7 --tag rosddns:armv7 --load .
#   docker save rosddns:armv7 --output rosddns-armv7.tar
FROM scratch
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
COPY dist/${TARGETOS}/${TARGETARCH}${TARGETVARIANT}/rosddns /bin/rosddns
# No root: the process only reads its configuration and opens outgoing
# connections.
USER 65534:65534
ENTRYPOINT ["/bin/rosddns"]
