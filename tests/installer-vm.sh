#!/bin/bash
# Linux, no host ports, host filesystem shares or KVM required.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
docker build -f tests/installer.Dockerfile --output "type=local,dest=$tmp" .
cd "$tmp"
gzip -d disk.img.gz
timeout 720 qemu-system-x86_64 \
  -machine q35 -accel tcg -cpu max -smp 2 -m 1200 -nodefaults -display none \
  -serial stdio -no-user-config -nic none -kernel vmlinuz -device virtio-rng-pci \
  -append 'fairway.vm=1 root=/dev/vda rw console=ttyS0 loglevel=3 systemd.show_status=false systemd.unit=graphical.target systemd.mask=getty.target systemd.mask=serial-getty@ttyS0.service' \
  -drive file=disk.img,format=raw,if=virtio | tee vm.log
grep -q '^FAIRWAY_VM_SUCCESS' vm.log
