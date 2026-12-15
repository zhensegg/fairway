#!/bin/sh
set -e
CONFIG="${CONFIG:-/etc/fairway/config.toml}"
case "${ROLE:-proxy}" in
  backend) exec fairway-fast-upstream "0.0.0.0:${BACKEND_PORT:-9003}" "${HOSTNAME:-b}" ;;
  proxy)
    if [ "$#" -gt 0 ]; then exec fairway "$@"; fi
    exec fairway "$CONFIG"
    ;;
  *) echo "unknown ROLE=$ROLE" >&2; exit 1 ;;
esac
