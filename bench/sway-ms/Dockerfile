# Option S trial: Sway (wlroots headless backend, pixman software renderer) + wayvnc,
# viewed in a browser through noVNC. No GPU, no display device. Runs under runsc (gVisor).
FROM debian:trixie-slim

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sway swaybg foot wayvnc novnc websockify chromium \
      fonts-dejavu-core fonts-noto-color-emoji ca-certificates procps python3 grim \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -u 10001 -m -s /bin/bash user

COPY sway.conf /etc/sway/config
COPY start.sh ms.sh rfb.py /usr/local/bin/
RUN chmod 755 /usr/local/bin/start.sh /usr/local/bin/ms.sh /usr/local/bin/rfb.py

EXPOSE 6080
CMD ["/usr/local/bin/start.sh"]
