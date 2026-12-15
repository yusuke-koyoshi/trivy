#!/bin/sh
# Regenerates ext4.sparse.gz and xfs.sparse.gz in this directory:
#
#   docker run --rm --privileged -v "$PWD:/out" alpine:3.23 sh /out/generate.sh
#
# The disks are made by the Linux kernel so that the directories and inodes are
# placed as on a real one. File contents are zeros, and the output holds only the
# 4 KB blocks that are not zero, each after its index in 8 bytes (big endian).
set -eu
apk add -q e2fsprogs xfsprogs python3

# Each top directory is a case of the test. Analyzers read few of the files on a
# disk, so the test skips the .so files.
populate() {
  # small: 900 small files, and a directory with more files than the inode cache
  # has entries
  for i in $(seq -w 300); do
    mkdir -p "$1/small/doc/pkg-$i"
    for f in README changelog copyright; do
      echo "$i $f" >"$1/small/doc/pkg-$i/$f"
    done
  done
  mkdir -p "$1/small/lib"
  for i in $(seq -w 3000); do
    echo "$i" >"$1/small/lib/$i.so"
  done
  for i in $(seq -w 30); do
    echo "$i" >"$1/small/lib/$i.json"
  done

  # large: files larger than the 64 MB that the EBS block cache holds
  for i in $(seq -w 8); do
    mkdir -p "$1/large/app-$i"
    echo "$i" >"$1/large/app-$i/config"
    dd if=/dev/zero of="$1/large/app-$i/data" bs=1M count=96 2>/dev/null
  done

  # scattered: 300 directories next to 2000 files, more entries than the inode
  # cache has. Each directory is written to the disk with its contents before the
  # next one, as when they are installed over time. XFS allocates inodes in chunks
  # of 64, so the inodes of these directories are far apart from each other.
  mkdir -p "$1/scattered"
  for i in $(seq -w 2000); do
    : >"$1/scattered/$i.so"
  done
  for i in $(seq -w 300); do
    mkdir "$1/scattered/app-$i"
    for j in $(seq -w 70); do
      : >"$1/scattered/app-$i/$j.so"
    done
    echo "$i" >"$1/scattered/app-$i/config"
    dd if=/dev/zero of="$1/scattered/app-$i/data.so" bs=1M count=1 conv=fsync 2>/dev/null
  done
}

for type in ext4 xfs; do
  img=/tmp/$type.img
  truncate -s 8G "$img"
  # The journals are left out or cleared to keep the output small.
  case $type in
    ext4) mkfs.ext4 -q -O ^has_journal "$img" ;;
    xfs) mkfs.xfs -q "$img" ;;
  esac
  mkdir -p /mnt/$type
  mount -o loop "$img" /mnt/$type
  populate /mnt/$type
  umount /mnt/$type
  [ $type = ext4 ] || xfs_repair -L "$img" >/dev/null 2>&1

  python3 - "$img" <<'PY' | gzip -9n >"/out/$type.sparse.gz"
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
size, pos = os.fstat(fd).st_size, 0
while pos < size:
    try:
        pos = os.lseek(fd, pos, os.SEEK_DATA) & ~4095
    except OSError:  # no more data
        break
    end = os.lseek(fd, pos, os.SEEK_HOLE)
    while pos < end:
        block = os.pread(fd, 4096, pos)
        if any(block):
            sys.stdout.buffer.write((pos // 4096).to_bytes(8, "big") + block)
        pos += 4096
PY
  rm "$img"
done
