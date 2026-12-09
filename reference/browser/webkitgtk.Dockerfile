ARG BASE
FROM ${BASE}
RUN apt-get update && apt-get install -y --no-install-recommends \
    webkitgtk-webdriver=2.54.3-1~deb13u1 libwebkit2gtk-4.1-0=2.54.3-1~deb13u1 \
    nodejs xvfb xauth dbus-x11 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
