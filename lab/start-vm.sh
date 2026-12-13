#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="$ROOT/lab/.cache"
BASE="$CACHE/nocloud_alpine-3.21.7-x86_64-bios-tiny-r0.qcow2"
OVERLAY="$CACHE/vm-overlay.qcow2"
SEED_ISO="$CACHE/seed.iso"
PAYLOAD_IMG="$CACHE/lab-payload.ext4"
PAYLOAD_DIR="$CACHE/payload"
PID_FILE="$CACHE/vm.pid"
LOG_FILE="$CACHE/vm-serial.log"
HTTP_PORT="${LAB_HTTP_PORT:-8880}"

if [[ ! -f "$BASE" ]]; then
  echo "Downloading Alpine Linux nocloud VM image..."
  curl -fsSL -o "$BASE" "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/cloud/nocloud_alpine-3.21.7-x86_64-bios-tiny-r0.qcow2"
  curl -fsSL -o "$BASE.sha512" "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/cloud/nocloud_alpine-3.21.7-x86_64-bios-tiny-r0.qcow2.sha512"
  want="$(cat "$BASE.sha512")"
  got="$(sha512sum "$BASE" | awk '{print $1}')"
  if [[ "$want" != "$got" ]]; then
    echo "error: SHA-512 mismatch on downloaded VM image" >&2
    exit 1
  fi
fi

if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "Stopping existing lab VM ($(cat "$PID_FILE"))..."
  "$ROOT/lab/stop-vm.sh"
fi

rm -f "$OVERLAY" "$SEED_ISO" "$PAYLOAD_IMG" "$LOG_FILE"
rm -rf "$PAYLOAD_DIR"
mkdir -p "$PAYLOAD_DIR"
cp "$ROOT/lab/app.py" "$PAYLOAD_DIR/app.py"

qemu-img create -f qcow2 -F qcow2 -b "$BASE" "$OVERLAY" 1G >/dev/null
python3 "$ROOT/lab/make_seed_iso.py" "$SEED_ISO" "$ROOT/lab/seed"
/sbin/mkfs.ext4 -q -F -L CAMIOLAB -d "$PAYLOAD_DIR" "$PAYLOAD_IMG" 8M

ACCEL=(-machine pc)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then
  ACCEL=(-enable-kvm -cpu host)
else
  ACCEL=(-accel tcg -cpu max)
fi

echo "Starting QEMU lab VM (target forwarded on http://127.0.0.1:${HTTP_PORT})..."
qemu-system-x86_64 \
  "${ACCEL[@]}" \
  -m 512 \
  -smp 2 \
  -display none \
  -smbios type=1,serial=ds=nocloud \
  -drive "file=${OVERLAY},if=virtio,format=qcow2" \
  -drive "file=${PAYLOAD_IMG},if=virtio,format=raw,readonly=on" \
  -cdrom "${SEED_ISO}" \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:8080" \
  -device virtio-net-pci,netdev=net0 \
  -serial "file:${LOG_FILE}" \
  -pidfile "${PID_FILE}" \
  -daemonize

echo -n "Waiting for AcmeLab target in VM to accept HTTP..."
for _ in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${HTTP_PORT}/" >/dev/null 2>&1; then
    echo " ready!"
    echo "Target URL : http://127.0.0.1:${HTTP_PORT}"
    echo "VM PID     : $(cat "$PID_FILE")"
    echo "Serial log : $LOG_FILE"
    exit 0
  fi
  sleep 1
  echo -n "."
done
echo ""
echo "VM failed to bring up http://127.0.0.1:${HTTP_PORT}/ in 90s. Tail of serial log:" >&2
tail -n 40 "$LOG_FILE" >&2 || true
exit 1
