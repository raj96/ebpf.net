# ebpf.net
This repo contains a set of examples for eBPF programs for networking (XDP and TC)

### Programs
* ***port-block***: The eBPF module contains 2 programs, 1 for XDP and 1 for TC. The XDP program adds the information for whether to block a port or not in the metadata of the packet, and the TC program reads the metadata and blocks or allows the packet.
