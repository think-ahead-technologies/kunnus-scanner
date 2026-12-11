# Runtime image for the kunnus CLI. kunnus is a static Go binary (CGO off)
# that never executes other programs, so the image carries nothing but the
# binary, CA certificates (registry pulls, `kunnus upload`, deps.dev), and the
# licence and notice texts: no shell, no package manager, no Go toolchain, no git.
#
# distroless/static provides ca-certificates, tzdata, /etc/passwd with the
# `nonroot` user (65532) and a world-writable /tmp, which container mode needs
# for its image blob. Pinned by digest; bump the tag and digest together.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG TARGETPLATFORM
COPY --chmod=0555 $TARGETPLATFORM/kunnus /kunnus
COPY --chmod=0444 LICENSE /usr/share/doc/kunnus/LICENSE
COPY --chmod=0444 NOTICE /usr/share/doc/kunnus/NOTICE
COPY _build/THIRD_PARTY_LICENSES /usr/share/doc/kunnus/THIRD_PARTY_LICENSES

# Never run as root. Scanning a bind mount only needs read access; to write
# --output into a host directory, run with the host user's ids
# (`docker run --user "$(id -u):$(id -g)" …`).
USER 65532:65532
WORKDIR /home/nonroot

ENTRYPOINT ["/kunnus"]
