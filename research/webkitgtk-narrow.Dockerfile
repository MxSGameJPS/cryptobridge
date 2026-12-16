FROM public.ecr.aws/docker/library/debian@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG REFERENCE_UID=1001
ARG REFERENCE_GID=1001
RUN apt-get update && apt-get install -y --no-install-recommends \
    webkitgtk-webdriver=2.54.3-1~deb13u1 libwebkit2gtk-4.1-0=2.54.3-1~deb13u1 \
    nodejs xvfb xauth dbus-x11 fonts-dejavu-core openbox=3.6.1-12+b2 \
    && rm -rf /var/lib/apt/lists/*
RUN test "$REFERENCE_UID" -gt 0 && test "$REFERENCE_GID" -gt 0 \
    && groupadd --gid "$REFERENCE_GID" reference \
    && useradd --uid "$REFERENCE_UID" --gid "$REFERENCE_GID" --create-home --shell /usr/sbin/nologin reference
ENV HOME=/home/reference
USER reference
