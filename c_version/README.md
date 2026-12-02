# Native Linux C Network Monitor (`c_version`)

A lightweight POSIX/Linux C99 implementation of the network monitor that directly queries `/proc/net/dev`, `/sys/class/net`, and probes public DNS resolvers via non-blocking TCP sockets.

## Compilation (on Linux)

```bash
cd c_version
make
```

## Running

```bash
# Default (all physical interfaces, 1s interval, 10MB/s threshold)
./netmon

# Custom interval and threshold (supports human-readable units like 5MB/s, 500KB/s)
./netmon -i 2 -t 5MB/s

# Monitor specific interface
./netmon -d eth0

# Custom /proc path (for containers or chroots)
./netmon -p /proc

# Run 5 iterations and exit
./netmon -c 5
```
