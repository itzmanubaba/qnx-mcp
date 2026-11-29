#!/usr/bin/env bash
# Headless QNX OS 8.0 x86_64 QEMU target for a Linux server - verified on QNX SDP 8.0 + patch set 8.0.6,
# Ubuntu 24.04, qemu-system-x86 8.2, no /dev/kvm (TCG). SSH comes up by itself; no guest-console steps.
#
#   ./scripts/bootstrap_qnx_qemu.sh                 # build ~/qnxvm-mcp, SSH on 127.0.0.1:2222
#   ~/qnxvm-mcp/run_headless.sh                     # boot (serial console; run it inside tmux)
#   ssh -i ~/.ssh/qnxvm_ed25519 -p 2222 root@127.0.0.1 uname -a
#
# Shared-VM policy: if something already answers on QNX_SSH_PORT, no new VM is built - reuse it, or pick
# a dedicated one:  QNX_VM_DIR=~/qnxvm-mcp2 QNX_SSH_PORT=2223 ./scripts/bootstrap_qnx_qemu.sh
#
# What this does differently from mkqnximage's own `--run` (and why):
#  * Networking: mkqnximage's QEMU runner creates a host bridge (br0), starts dnsmasq and makes
#    qemu-bridge-helper setuid root. On a server we use QEMU user-mode networking + port forwards instead.
#  * sshd: the stock image's sshd (OpenSSH 10.4) segfaults while loading its RSA host key - any RSA key,
#    and also with more than one HostKey line - and the stock config has two. We ship an ed25519-only
#    config and start sshd from post_startup with `-D ... &`: when sshd daemonizes itself from the boot
#    script, the listener dies on the first connection ("recv_rexec_state: ssh_msg_recv failed").
set -euo pipefail

if [[ -z "${QNX_SDP_DIR:-}" ]]; then
  for cand in "$HOME/qnx800" "$HOME/qnx/qnx800" "/opt/qnx800" "/opt/qnx/qnx800"; do
    if [[ -f "$cand/qnxsdp-env.sh" ]]; then QNX_SDP_DIR="$cand"; break; fi
  done
fi
QNX_SDP_DIR="${QNX_SDP_DIR:-$HOME/qnx800}"
VM_DIR="${QNX_VM_DIR:-$HOME/qnxvm-mcp}"
SSH_KEY="${QNX_SSH_KEY:-$HOME/.ssh/qnxvm_ed25519}"   # dedicated key: only its .pub is baked into the image
SSH_PORT="${QNX_SSH_PORT:-2222}"

case "$(realpath -m "$VM_DIR")" in
  "/"|"$HOME"|"/data"|*/aegis|*/aegis/*)
    echo "ERROR: refusing VM_DIR=$VM_DIR (use a dedicated directory such as ~/qnxvm-mcp)."; exit 1;;
esac

echo "[0/5] Checking whether 127.0.0.1:$SSH_PORT is already in use..."
if (exec 3<>"/dev/tcp/127.0.0.1/$SSH_PORT") 2>/dev/null; then
  echo "Port $SSH_PORT is already in use (probably a running QNX VM). Not building another one."
  echo "  Reuse it:  export QNX_SSH_PORT=$SSH_PORT QNX_REMOTE_WORKDIR=/data/qnx-mcp"
  echo "  Or:        QNX_VM_DIR=~/qnxvm-mcp2 QNX_SSH_PORT=2223 $0"
  exit 0
fi

echo "[1/5] Checking QNX SDP 8.0 at $QNX_SDP_DIR..."
if [[ ! -f "$QNX_SDP_DIR/qnxsdp-env.sh" ]]; then
  echo "ERROR: $QNX_SDP_DIR/qnxsdp-env.sh not found. Install SDP 8.0 first (codelab/CODELAB.md, Step 1.2)."
  exit 1
fi
# shellcheck source=/dev/null
source "$QNX_SDP_DIR/qnxsdp-env.sh" >/dev/null
for cmd in qcc mkqnximage qemu-system-x86_64 ssh-keygen; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: '$cmd' not in PATH (apt-get install -y qemu-system-x86 openssh-client)"; exit 1; }
done
MKQ_INPUTS="$(dirname "$(command -v mkqnximage)")/../mkqnximage/inputs/system.build"
[[ -f "$MKQ_INPUTS" ]] || { echo "ERROR: mkqnximage inputs not found at $MKQ_INPUTS"; exit 1; }

echo "[2/5] SSH key $SSH_KEY..."
if [[ ! -f "${SSH_KEY}.pub" ]]; then
  mkdir -p "$(dirname "$SSH_KEY")"
  ssh-keygen -q -t ed25519 -N "" -C qnxvm -f "$SSH_KEY"
fi

write_snippets() {
  mkdir -p local/snippets
  {
    echo "# qnx-mcp: stock sshd segfaults on an RSA HostKey / >1 HostKey line; ship an ed25519-only copy."
    awk '/^\[perms=444\] etc\/ssh\/sshd_config=\{/{p=1} p{print} p&&/^\}/{exit}' "$MKQ_INPUTS" \
      | grep -v ssh_host_rsa_key | sed 's|etc/ssh/sshd_config=|etc/ssh/sshd_config.qnxmcp=|'
  } > local/snippets/system_files.custom
  grep -q 'sshd_config.qnxmcp={' local/snippets/system_files.custom \
    || { echo "ERROR: could not extract sshd_config from $MKQ_INPUTS"; exit 1; }
  # Note: unlike mkqnximage's builtin snippets, .custom lines are copied verbatim (no '@' prefix).
  cat > local/snippets/post_start.custom <<'EOF'
# qnx-mcp: the stock sshd start crashes (see system_files.custom). Run sshd in the foreground (-D) and
# background it; daemonizing from the boot script kills the listener on its first connection.
echo "---> Starting sshd (qnx-mcp ed25519-only config)"
/system/bin/sshd -D -f /system/etc/ssh/sshd_config.qnxmcp -E /tmp/sshd.log </dev/null >/dev/null 2>&1 &
EOF
}

echo "[3/5] Building the QNX 8.0 image in $VM_DIR..."
if [[ -f "$VM_DIR/output/ifs.bin" && "${FORCE_REBUILD:-0}" != "1" ]]; then
  echo "  Existing image found (FORCE_REBUILD=1 to rebuild)."
else
  if [[ ! -f "$VM_DIR/local/options" ]]; then
    rm -rf "$VM_DIR" && mkdir -p "$VM_DIR"
    (cd "$VM_DIR" && mkqnximage --noprompt --type=qemu --arch=x86_64 --hostname=qnxmcp \
        --ssh-ident="${SSH_KEY}.pub" --sshd-pregen=yes --python=yes --build)
  fi
  (cd "$VM_DIR" && write_snippets && mkqnximage --noprompt --build)
  grep -q 'sshd_config.qnxmcp' "$VM_DIR/output/build/post_startup.sh" \
    || { echo "ERROR: sshd workaround did not make it into the image"; exit 1; }
fi

echo "[4/5] Writing $VM_DIR/run_headless.sh..."
cat > "$VM_DIR/run_headless.sh" <<'EOF'
#!/usr/bin/env bash
# Headless QNX 8.0 x86_64 QEMU launcher (user-mode networking, no host bridge/root changes).
# Disk/boot args mirror $QNX_HOST/../common/mkqnximage/qemu/runimage; only networking differs.
set -euo pipefail
cd "$(dirname "$0")"
SSH_PORT="${QNX_SSH_PORT:-__SSH_PORT__}"
UDP_CTRL_PORT="${QNX_UDP_CTRL_PORT:-5555}"
UDP_TELEM_PORT="${QNX_UDP_TELEM_PORT:-5556}"
if [[ -r /dev/kvm && -w /dev/kvm ]]; then CPU=(-enable-kvm -cpu host); else CPU=(-cpu "${QNX_VM_CPU:-max}"); fi
exec qemu-system-x86_64 \
  -pidfile output/qemu.pid -nographic -serial mon:stdio \
  -m "${QNX_VM_MEM:-2G}" -smp "${QNX_VM_CORES:-2}" "${CPU[@]}" \
  -drive file=output/disk-qemu.vmdk,if=ide,id=drv0 \
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=udp:127.0.0.1:${UDP_CTRL_PORT}-:${UDP_CTRL_PORT},hostfwd=udp:127.0.0.1:${UDP_TELEM_PORT}-:${UDP_TELEM_PORT}" \
  -device virtio-net-pci,netdev=net0 \
  -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
  -kernel output/ifs.bin
EOF
sed -i "s/__SSH_PORT__/$SSH_PORT/" "$VM_DIR/run_headless.sh"
chmod +x "$VM_DIR/run_headless.sh"

echo "[5/5] Done."
echo "  Boot:       tmux new -d -s qnxvm $VM_DIR/run_headless.sh   (stop: kill \$(cat $VM_DIR/output/qemu.pid))"
echo "  SSH:        ssh -i $SSH_KEY -p $SSH_PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1 uname -a"
echo "  qnx-mcp:    export QNX_SDP_DIR=$QNX_SDP_DIR QNX_SSH_PORT=$SSH_PORT QNX_SSH_KEY=$SSH_KEY"
