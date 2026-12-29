/*
 * Headers-only capture of tunnelled packets for IPsec Pocket.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 */

#include "packet_capture.h"

#include <linux/if.h>
#include <linux/if_tun.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/time.h>

typedef struct {
	uint32_t sec;
	uint32_t usec;
	uint32_t len;
	uint16_t caplen;
	uint8_t data[PACKET_CAPTURE_SNAPLEN];
} record_t;

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static record_t *records;
static int64_t values[PACKET_CAPTURE_VALUES];
static char device[PACKET_CAPTURE_DEVICE_LEN];

static size_t min_len(size_t a, size_t b)
{
	return a < b ? a : b;
}

size_t packet_capture_header_len(const uint8_t *data, size_t len)
{
	size_t hdr;
	uint8_t proto;

	if (len >= 20 && data[0] >> 4 == 4)
	{
		hdr = (data[0] & 0x0f) * 4;
		if (hdr < 20 || hdr > len)
		{
			return 20;
		}
		proto = data[9];
		if ((data[6] & 0x1f) || data[7])
		{	/* later fragments have no transport header */
			return hdr;
		}
	}
	else if (len >= 40 && data[0] >> 4 == 6)
	{
		hdr = 40;
		proto = data[6];
	}
	else
	{
		return 0;
	}
	switch (proto)
	{
		case 6: /* TCP */
			if (len >= hdr + 20)
			{
				size_t tcp = (data[hdr + 12] >> 4) * 4;

				hdr += tcp < 20 ? 20 : tcp;
			}
			break;
		case 1: /* ICMP */
		case 17: /* UDP */
		case 58: /* ICMPv6 */
			if (len >= hdr + 8)
			{
				hdr += 8;
			}
			break;
		default:
			break;
	}
	return min_len(min_len(hdr, len), PACKET_CAPTURE_SNAPLEN);
}

void packet_capture_new_tunnel()
{
	pthread_mutex_lock(&mutex);
	values[PACKET_CAPTURE_RX_BYTES] = 0;
	values[PACKET_CAPTURE_TX_BYTES] = 0;
	values[PACKET_CAPTURE_ACTIVE] = 0;
	values[PACKET_CAPTURE_GENERATION]++;
	pthread_mutex_unlock(&mutex);
}

void packet_capture_set_device(int tunfd)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	if (tunfd < 0 || ioctl(tunfd, TUNGETIFF, &ifr) != 0)
	{
		ifr.ifr_name[0] = '\0';
	}
	pthread_mutex_lock(&mutex);
	memset(device, 0, sizeof(device));
	memcpy(device, ifr.ifr_name, IFNAMSIZ);
	pthread_mutex_unlock(&mutex);
}

void packet_capture_device(char out[PACKET_CAPTURE_DEVICE_LEN])
{
	pthread_mutex_lock(&mutex);
	memcpy(out, device, sizeof(device));
	pthread_mutex_unlock(&mutex);
}

void packet_capture_packet(const uint8_t *data, size_t len, bool inbound)
{
	struct timeval tv;
	record_t *record;
	size_t caplen;

	pthread_mutex_lock(&mutex);
	values[inbound ? PACKET_CAPTURE_RX_BYTES : PACKET_CAPTURE_TX_BYTES] += len;
	if (values[PACKET_CAPTURE_ACTIVE] && records)
	{
		caplen = packet_capture_header_len(data, len);
		if (caplen)
		{
			gettimeofday(&tv, NULL);
			record = &records[values[PACKET_CAPTURE_COUNT]++];
			record->sec = tv.tv_sec;
			record->usec = tv.tv_usec;
			record->len = len;
			record->caplen = caplen;
			memcpy(record->data, data, caplen);
			if (values[PACKET_CAPTURE_COUNT] >= PACKET_CAPTURE_MAX)
			{
				values[PACKET_CAPTURE_ACTIVE] = 0;
			}
		}
	}
	pthread_mutex_unlock(&mutex);
}

void packet_capture_sample(int action, int64_t out[PACKET_CAPTURE_VALUES])
{
	pthread_mutex_lock(&mutex);
	switch (action)
	{
		case PACKET_CAPTURE_START:
			if (!records)
			{
				records = calloc(PACKET_CAPTURE_MAX, sizeof(record_t));
			}
			values[PACKET_CAPTURE_COUNT] = 0;
			values[PACKET_CAPTURE_ACTIVE] = records != NULL;
			break;
		case PACKET_CAPTURE_STOP:
			values[PACKET_CAPTURE_ACTIVE] = 0;
			break;
		case PACKET_CAPTURE_CLEAR:
			values[PACKET_CAPTURE_ACTIVE] = 0;
			values[PACKET_CAPTURE_COUNT] = 0;
			free(records);
			records = NULL;
			break;
		default:
			break;
	}
	memcpy(out, values, sizeof(values));
	pthread_mutex_unlock(&mutex);
}

static uint8_t *put32(uint8_t *pos, uint32_t value)
{
	memcpy(pos, &value, sizeof(value));
	return pos + sizeof(value);
}

uint8_t *packet_capture_pcap(size_t *len)
{
	uint8_t *file, *pos;
	size_t size = 24;
	int64_t i;

	pthread_mutex_lock(&mutex);
	for (i = 0; records && i < values[PACKET_CAPTURE_COUNT]; i++)
	{
		size += 16 + records[i].caplen;
	}
	file = pos = malloc(size);
	if (file)
	{
		pos = put32(pos, 0xa1b2c3d4);
		pos = put32(pos, 2 | 4 << 16);
		pos = put32(pos, 0);
		pos = put32(pos, 0);
		pos = put32(pos, PACKET_CAPTURE_SNAPLEN);
		pos = put32(pos, 101); /* LINKTYPE_RAW */
		for (i = 0; records && i < values[PACKET_CAPTURE_COUNT]; i++)
		{
			pos = put32(pos, records[i].sec);
			pos = put32(pos, records[i].usec);
			pos = put32(pos, records[i].caplen);
			pos = put32(pos, records[i].len);
			memcpy(pos, records[i].data, records[i].caplen);
			pos += records[i].caplen;
		}
		*len = size;
	}
	pthread_mutex_unlock(&mutex);
	return file;
}
