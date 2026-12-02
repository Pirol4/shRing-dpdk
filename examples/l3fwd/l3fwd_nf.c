/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2026 Filipe Pirola
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_common.h>
#include <rte_lcore.h>
#include <rte_malloc.h>

#include "l3fwd.h"
#include "l3fwd_nf.h"

#define NF_ENTRIES_DEFAULT 10000000UL
#define NF_ENTRIES_MAX 200000000UL
#define NF_SERVERS_DEFAULT 32
#define NF_SERVERS_MAX 200

enum l3fwd_nf_kind l3fwd_nf_kind;
uint32_t l3fwd_nf_servers;

static unsigned long
nf_env_number(const char *name, unsigned long fallback, unsigned long min,
	      unsigned long max)
{
	const char *env = getenv(name);
	char *end;
	unsigned long value;

	if (env == NULL || *env == '\0')
		return fallback;
	value = strtoul(env, &end, 10);
	if (*end != '\0' || value < min || value > max)
		rte_exit(EXIT_FAILURE, "%s=%s: want %lu-%lu\n", name, env,
			 min, max);
	return value;
}

void
l3fwd_nf_init(void)
{
	const char *kind = getenv("L3FWD_NF");
	struct l3fwd_nf_entry *table;
	unsigned long entries;
	unsigned int lcore_id, rx_lcores = 0, seg = 0;
	uint64_t seg_n;

	for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++)
		memset(&lcore_conf[lcore_id].nf, 0,
		       sizeof(lcore_conf[lcore_id].nf));
	if (kind == NULL || *kind == '\0' || strcmp(kind, "none") == 0) {
		l3fwd_nf_kind = L3FWD_NF_NONE;
		printf("NF: none\n");
		return;
	}
	if (strcmp(kind, "nat") == 0)
		l3fwd_nf_kind = L3FWD_NF_NAT;
	else if (strcmp(kind, "lb") == 0)
		l3fwd_nf_kind = L3FWD_NF_LB;
	else
		rte_exit(EXIT_FAILURE, "L3FWD_NF=%s: want nat, lb or none\n",
			 kind);
	entries = nf_env_number("L3FWD_NF_ENTRIES", NF_ENTRIES_DEFAULT, 1024,
				NF_ENTRIES_MAX);
	l3fwd_nf_servers = nf_env_number("L3FWD_NF_SERVERS",
					 NF_SERVERS_DEFAULT, 1,
					 NF_SERVERS_MAX);
	for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++)
		if (lcore_conf[lcore_id].n_rx_queue > 0)
			rx_lcores++;
	if (rx_lcores == 0)
		rte_exit(EXIT_FAILURE, "L3FWD_NF: no Rx lcore\n");
	seg_n = entries / rx_lcores;
	/* On the main lcore's socket: the NIC's, where the lcores are. */
	table = rte_zmalloc_socket("l3fwd_nf", seg_n * rx_lcores *
				   sizeof(*table), RTE_CACHE_LINE_SIZE,
				   rte_socket_id());
	if (table == NULL)
		rte_exit(EXIT_FAILURE, "cannot allocate the NF table (%" PRIu64
			 " MiB)\n", seg_n * rx_lcores * sizeof(*table) >> 20);
	for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
		struct l3fwd_nf *nf = &lcore_conf[lcore_id].nf;

		if (lcore_conf[lcore_id].n_rx_queue == 0)
			continue;
		nf->seg = table + seg_n * seg++;
		nf->seg_n = seg_n;
	}
	printf("NF: %s, %" PRIu64 " entries of %zu B (%" PRIu64 " MiB) in %u"
	       " segments of %" PRIu64 ", %u probes", kind, seg_n * rx_lcores,
	       sizeof(*table), seg_n * rx_lcores * sizeof(*table) >> 20,
	       rx_lcores, seg_n, L3FWD_NF_PROBE);
	if (l3fwd_nf_kind == L3FWD_NF_LB)
		printf(", %u servers", l3fwd_nf_servers);
	printf("\n");
}

void
l3fwd_nf_reset(struct l3fwd_nf *nf)
{
	nf->pkts = 0;
	nf->flows = 0;
	nf->evictions = 0;
	nf->cycles = 0;
}

void
l3fwd_nf_report(unsigned int lcore_id, uint64_t rx_pkts)
{
	const struct l3fwd_nf *nf = &lcore_conf[lcore_id].nf;

	if (l3fwd_nf_kind == L3FWD_NF_NONE || nf->seg == NULL)
		return;
	printf("NF lcore %u: kind=%s pkts=%" PRIu64 " new_flows=%" PRIu64
	       " evictions=%" PRIu64 " nf_cyc/pkt=%.1f\n", lcore_id,
	       l3fwd_nf_kind == L3FWD_NF_NAT ? "nat" : "lb", nf->pkts,
	       nf->flows, nf->evictions,
	       rx_pkts ? (double)nf->cycles / rx_pkts : 0.0);
}
