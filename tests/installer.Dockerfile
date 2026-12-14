FROM ubuntu:24.04 AS guest
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl openssl python3 systemd sudo && rm -rf /var/lib/apt/lists/*
WORKDIR /test
COPY tests/installer.py tests/installer-guest.sh cloud/control.py cloud/monitoring.py deploy/agent.py ./
COPY tests/installer-vm.service /etc/systemd/system/
RUN ln -s /usr/lib/systemd/systemd /sbin/init && \
    systemctl enable installer-vm.service && echo localhost > /etc/hostname
COPY dist/ dist/

FROM ubuntu:24.04 AS disk
RUN apt-get update && \
    kernel=$(apt-cache depends linux-image-virtual | awk '/Depends: linux-image-[0-9]/{print $2; exit}') && \
    test -n "$kernel" && apt-get download "$kernel" && dpkg-deb -x linux-image-*.deb /kernel && \
    cp /kernel/boot/vmlinuz-* /vmlinuz
COPY --from=guest / /guest/
RUN echo '127.0.0.1 localhost' > /guest/etc/hosts && \
    mkfs.ext4 -q -F -d /guest /disk.img 1G && gzip -1 /disk.img

FROM scratch
COPY --from=disk /disk.img.gz /vmlinuz /
