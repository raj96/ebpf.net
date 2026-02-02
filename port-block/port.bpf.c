#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <netinet/in.h>
#include <linux/tcp.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef PORT_TO_BLOCK
#define PORT_TO_BLOCK 80
#endif

struct meta {
    __u8 block;
} __attribute__((aligned(4)));

SEC("xdp")
int xdp_port_block_mark(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (struct ethhdr *)(long)(ctx->data);

    if ((void *)(eth + 1) > data_end) {
        bpf_printk("[xdp_port_block_mark]: eth + 1 > data_end");
        return XDP_ABORTED;
    }

    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) {
//        bpf_printk("[xdp_port_block_mark] Not an IP packet: %X != %X", bpf_ntohs(eth->h_proto), ETH_P_IP);
        return XDP_PASS; 
    }

    struct iphdr *ip = (struct iphdr *)(eth + 1);
    if ((void *)(ip + 1) > data_end) {
        bpf_printk("[xdp_port_block_mark]: ip + 1 > data_end");
        return XDP_ABORTED;
    }

    // Since ip->protocol is 1 byte, endian-ness does not matter, and hence no call to bpf_ntohs
    if (ip->protocol != IPPROTO_TCP) {
//        bpf_printk("[xdp_port_block_mark] Not a TCP packet: %X != %X", ip->protocol, IPPROTO_TCP);
        return XDP_PASS;
    }

    struct tcphdr *tcp = (struct tcphdr *)(ip + 1);
    if ((void *)(tcp + 1) > data_end) {
        bpf_printk("[xdp_port_block_mark]: tcp + 1 > data_end");
        return XDP_ABORTED;
    }

//    bpf_printk("[xdp_port_block_mark] Source port: %d", bpf_ntohs(tcp->source));
//    bpf_printk("[xdp_port_block_mark] Destination port: %d", bpf_ntohs(tcp->dest));
    if (bpf_ntohs(tcp->dest) == PORT_TO_BLOCK) {
        int err;
        if ((err = bpf_xdp_adjust_meta(ctx, -((int)sizeof(struct meta)))) < 0) {
            bpf_printk("[xdp_port_block_mark] Could not allocate space for metadata: %d", err);
            return XDP_PASS;
        }
        struct meta *m = (struct meta *)(long)(ctx->data_meta);
        if ((void *)(m + 1) > (void *)(long)ctx->data) {
            bpf_printk("[xdp_port_block_mark] No space for metadata");
        } else {
            bpf_printk("[xdp_port_block_mark] Metadata added to packet");
            m->block = 1;
        }
    } 
    return XDP_PASS;
}


#include <linux/pkt_cls.h>

SEC("tc")
int tc_port_block(struct __sk_buff *s) {
    struct meta *m = (struct meta *)(long)s->data_meta;
    if ((void *)(m + 1) > (void *)(long)s->data) {
        // If reading the metadata was not possible, just let it pass
        return TC_ACT_OK;
    }
    if (m->block) {
        bpf_printk("[tc_port_block] Block found, shooting it down");
        return TC_ACT_SHOT;
    }

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
