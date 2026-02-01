CC=clang
IFDEV=wlp0s20f3

.PHONY:
attach: port.bpf.o
	sudo bpftool prog load $< /sys/fs/bpf/port
	sudo bpftool net attach xdp pinned /sys/fs/bpf/port dev $(IFDEV)
	sudo tc qdisc add dev $(IFDEV) clsact
	sudo tc filter add dev $(IFDEV) ingress bpf direct-action obj $< sec tc

.PHONY:
detach:
	sudo bpftool net detach xdp dev $(IFDEV)
	sudo rm -f /sys/fs/bpf/port
	sudo tc qdisc del dev $(IFDEV) clsact

.PHONY:
clean:
	rm *.o

%.bpf.o:  %.bpf.c
	$(CC) -target bpf -D__x86_64__ -O3 -c $< -o $@


