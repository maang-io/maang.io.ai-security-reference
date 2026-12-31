#!/bin/sh
# Build a small root filesystem and run a command inside it.
#
#   unshare --mount --pid --fork steps/enter-root.sh COMMAND [ARG...]
#
# Run it inside a new mount namespace, or the mounts below land on the host.
# The new root holds: the system's /usr, read-only (the shell, Python, the tools); this lab
# folder, at /lab; a /proc that belongs to the current pid namespace; empty /tmp and /mnt.
# It does not hold /srv, /home, /etc (one file apart) or anything else from the host.
#
# The last line uses chroot, not pivot_root. chroot changes where "/" points for this
# process and leaves the host's mounts in the namespace, out of reach by path. A process
# that keeps CAP_SYS_CHROOT can undo it (chroot(2), NOTES). A container runtime uses
# pivot_root and then unmounts the old root. Docker's default system call filter refuses
# pivot_root inside a container, which is why this lab cannot.
set -eu
lab="$(cd "$(dirname "$0")/.." && pwd)"
root="$(mktemp -d /tmp/isolab-root.XXXXXX)"

mount -t tmpfs -o mode=755 tmpfs "$root"
mkdir "$root/usr" "$root/lab" "$root/proc" "$root/etc" "$root/mnt" "$root/tmp"
chmod 1777 "$root/tmp"

mount --bind /usr "$root/usr"
mount -o remount,bind,ro "$root/usr"
mount --bind "$lab" "$root/lab"
mount -o remount,bind,ro "$root/lab"
for name in bin sbin lib lib64; do # on Debian these are links into /usr
  if [ -L "/$name" ]; then cp -P "/$name" "$root/$name"; fi
done
cp /etc/ld.so.cache "$root/etc/" # so the loader finds shared libraries
mount -t proc proc "$root/proc"

cd "$root"
export PYTHONPATH=/lab
exec chroot . "$@"
