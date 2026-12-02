/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Filipe Pirola
 */

/*
 * Stateful network functions for the evaluation: NAT and a load balancer,
 * as in the rxBisect paper (OSDI '25, section 6), which runs FastClick's:
 * "NAT remaps network addresses. LB assigns flows to one of 32 servers.
 * Both rewrite packet IP headers, using a 10 M-entry hash table to maintain
 * state."
 *
 * The flow table holds L3FWD_NF_ENTRIES entries of 32 bytes (10 M: 320 MB,
 * far beyond the LLC), split into one segment per Rx lcore: RSS sends all of
 * a flow's packets to one queue, so each lcore owns its flows and no entry is
 * shared or locked. A packet's 5-tuple is hashed (CRC32) into its lcore's
 * segment and looked up over four slots (linear probing); a new flow takes
 * an empty slot, or evicts the first one when all four are taken.
 *   nat: a new flow gets the public address 203.0.113.1 and the next source
 *        port of its lcore; every packet's source address and port are
 *        rewritten.
 *   lb:  a new flow gets the next of L3FWD_NF_SERVERS servers, round robin;
 *        every packet's destination becomes that server, 198.18.<p>.<2+s>,
 *        inside the /24 l3fwd routes to the same port.
 * IPv4 and UDP/TCP checksums are updated incrementally (RFC 1624), as
 * FastClick does; a UDP checksum of 0 stays 0. Anything else passes
 * untouched. Routing (LPM) runs after the rewrite, on the new header.
 *
 * Environment (read once at start-up):
 *   L3FWD_NF=nat|lb           the network function (unset: none)
 *   L3FWD_NF_ENTRIES=N        flow table entries in all (default 10000000)
 *   L3FWD_NF_SERVERS=S        lb servers (default 32, at most 200)
 * Only the LPM main loop (l3fwd's default) runs it.
 */

#ifndef __L3FWD_NF_H__
#define __L3FWD_NF_H__

#include <stdint.h>

#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_cycles.h>
#include <rte_ether.h>
#include <rte_hash_crc.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>
#include <rte_udp.h>

enum l3fwd_nf_kind {
	L3FWD_NF_NONE = 0,
	L3FWD_NF_NAT,
	L3FWD_NF_LB,
};

#define L3FWD_NF_PROBE 4

struct l3fwd_nf_entry {
	uint32_t src;          /* key: addresses and ports as on the wire */
	uint32_t dst;
	uint16_t sport;
	uint16_t dport;
	uint8_t proto;
	uint8_t used;
	uint16_t pad0;
	uint32_t new_addr;     /* value: rewritten address (network order) */
	uint16_t new_port;     /* nat: rewritten source port (network order) */
	uint16_t pad1;
	uint64_t pad2;
} __rte_aligned(32);

/* Per-lcore state, written only by its lcore after start-up. */
struct l3fwd_nf {
	struct l3fwd_nf_entry *seg; /* this lcore's segment of the table */
	uint64_t seg_n;             /* entries in it */
	uint32_t next;              /* nat: next port; lb: next server */
	uint64_t pkts;              /* packets rewritten */
	uint64_t flows;             /* new flows inserted */
	uint64_t evictions;         /* inserts that evicted a flow */
	uint64_t cycles;            /* TSC in the NF, same span as rx_pkts */
};

extern enum l3fwd_nf_kind l3fwd_nf_kind;
extern uint32_t l3fwd_nf_servers;

/* Parse the environment, allocate the table, give each Rx lcore a segment. */
void l3fwd_nf_init(void);

/* Forget what was counted so far (the flow table is kept). */
void l3fwd_nf_reset(struct l3fwd_nf *nf);

/* Print the lcore's NF results at exit. */
void l3fwd_nf_report(unsigned int lcore_id, uint64_t rx_pkts);

/* One's complement sum folded to 16 bits. */
static inline uint16_t
l3fwd_nf_fold(uint32_t s)
{
	s = (s & 0xffff) + (s >> 16);
	s = (s & 0xffff) + (s >> 16);
	return (uint16_t)s;
}

/* RFC 1624 eqn. 3: HC' = ~(~HC + ~m + m'), for a 32-bit field. */
static inline void
l3fwd_nf_csum4(uint16_t *sum, uint32_t from, uint32_t to)
{
	uint32_t s = (uint16_t)~*sum;

	s += (uint16_t)~(from >> 16) + (uint16_t)~(from & 0xffff);
	s += (to >> 16) + (to & 0xffff);
	*sum = (uint16_t)~l3fwd_nf_fold(s);
}

/* The same for a 16-bit field. */
static inline void
l3fwd_nf_csum2(uint16_t *sum, uint16_t from, uint16_t to)
{
	uint32_t s = (uint16_t)~*sum;

	s += (uint16_t)~from + to;
	*sum = (uint16_t)~l3fwd_nf_fold(s);
}

/* Find or insert the packet's flow in the lcore's segment. */
static inline struct l3fwd_nf_entry *
l3fwd_nf_lookup(struct l3fwd_nf *nf, uint32_t src, uint32_t dst,
		uint16_t sport, uint16_t dport, uint8_t proto)
{
	struct l3fwd_nf_entry *e, *free_e = NULL;
	uint32_t h;
	uint64_t idx;
	int i;

	h = rte_hash_crc_4byte(src, 0x6d5a56da);
	h = rte_hash_crc_4byte(dst, h);
	h = rte_hash_crc_4byte(((uint32_t)sport << 16) | dport, h);
	h = rte_hash_crc_1byte(proto, h);
	/* An index in [0, seg_n) without a division. */
	idx = ((uint64_t)h * nf->seg_n) >> 32;
	for (i = 0; i < L3FWD_NF_PROBE; i++) {
		e = &nf->seg[(idx + i) % nf->seg_n];
		if (!e->used) {
			if (free_e == NULL)
				free_e = e;
			continue;
		}
		if (e->src == src && e->dst == dst && e->sport == sport &&
		    e->dport == dport && e->proto == proto)
			return e;
	}
	if (free_e == NULL) {
		free_e = &nf->seg[idx % nf->seg_n];
		nf->evictions++;
	}
	e = free_e;
	e->src = src;
	e->dst = dst;
	e->sport = sport;
	e->dport = dport;
	e->proto = proto;
	e->used = 1;
	if (l3fwd_nf_kind == L3FWD_NF_NAT) {
		e->new_addr = rte_cpu_to_be_32(RTE_IPV4(203, 0, 113, 1));
		e->new_port = rte_cpu_to_be_16(1024 + nf->next);
		nf->next = (nf->next + 1) % (65536 - 1024);
	} else {
		/* 198.18.<p>.<2+s>: the same /24, so the same port. */
		e->new_addr = (dst & rte_cpu_to_be_32(0xffffff00)) |
			      rte_cpu_to_be_32(2 + nf->next);
		e->new_port = 0;
		nf->next = (nf->next + 1) % l3fwd_nf_servers;
	}
	nf->flows++;
	return e;
}

/* The NF on one non-empty burst; its time goes to nf->cycles. */
static inline void
l3fwd_nf_do(struct l3fwd_nf *nf, struct rte_mbuf **pkts, int nb_rx)
{
	uint64_t start;
	int p;

	if (likely(l3fwd_nf_kind == L3FWD_NF_NONE))
		return;
	start = rte_rdtsc();
	for (p = 0; p < nb_rx; p++) {
		struct rte_ether_hdr *eth =
			rte_pktmbuf_mtod(pkts[p], struct rte_ether_hdr *);
		struct rte_ipv4_hdr *ip;
		struct l3fwd_nf_entry *e;
		uint16_t *l4, *l4_sum;
		uint8_t proto;

		if (eth->ether_type != rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4))
			continue;
		ip = (struct rte_ipv4_hdr *)(eth + 1);
		proto = ip->next_proto_id;
		if (proto != IPPROTO_UDP && proto != IPPROTO_TCP)
			continue;
		l4 = (uint16_t *)((uint8_t *)ip +
				  (ip->version_ihl & RTE_IPV4_HDR_IHL_MASK) *
				  RTE_IPV4_IHL_MULTIPLIER);
		l4_sum = proto == IPPROTO_UDP ?
			&((struct rte_udp_hdr *)l4)->dgram_cksum :
			&((struct rte_tcp_hdr *)l4)->cksum;
		e = l3fwd_nf_lookup(nf, ip->src_addr, ip->dst_addr, l4[0],
				    l4[1], proto);
		if (l3fwd_nf_kind == L3FWD_NF_NAT) {
			l3fwd_nf_csum4(&ip->hdr_checksum, ip->src_addr,
				       e->new_addr);
			if (proto == IPPROTO_TCP || *l4_sum != 0) {
				l3fwd_nf_csum4(l4_sum, ip->src_addr,
					       e->new_addr);
				l3fwd_nf_csum2(l4_sum, l4[0], e->new_port);
			}
			ip->src_addr = e->new_addr;
			l4[0] = e->new_port;
		} else {
			l3fwd_nf_csum4(&ip->hdr_checksum, ip->dst_addr,
				       e->new_addr);
			if (proto == IPPROTO_TCP || *l4_sum != 0)
				l3fwd_nf_csum4(l4_sum, ip->dst_addr,
					       e->new_addr);
			ip->dst_addr = e->new_addr;
		}
		nf->pkts++;
	}
	nf->cycles += rte_rdtsc() - start;
}

#endif /* __L3FWD_NF_H__ */
