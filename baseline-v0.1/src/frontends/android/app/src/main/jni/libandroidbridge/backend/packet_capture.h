/*
 * Headers-only capture of tunnelled packets for IPsec Pocket.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 */

#ifndef PACKET_CAPTURE_H_
#define PACKET_CAPTURE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Maximum number of packets kept, recording stops when it is reached */
#define PACKET_CAPTURE_MAX 5000

/** Maximum number of header bytes kept per packet */
#define PACKET_CAPTURE_SNAPLEN 120

/** Actions accepted by packet_capture_sample() */
typedef enum {
	/** only read the counters */
	PACKET_CAPTURE_READ = 0,
	/** discard old packets and start recording */
	PACKET_CAPTURE_START = 1,
	/** stop recording, keep the packets */
	PACKET_CAPTURE_STOP = 2,
	/** stop recording and discard the packets */
	PACKET_CAPTURE_CLEAR = 3,
} packet_capture_action_t;

/** Values written by packet_capture_sample() */
enum {
	PACKET_CAPTURE_RX_BYTES,
	PACKET_CAPTURE_TX_BYTES,
	PACKET_CAPTURE_COUNT,
	PACKET_CAPTURE_ACTIVE,
	PACKET_CAPTURE_GENERATION,
	PACKET_CAPTURE_VALUES,
};

/** A new tunnel was established: reset traffic counters, stop recording */
void packet_capture_new_tunnel();

/** Remember the name of the TUN device, a negative fd clears it */
void packet_capture_set_device(int tunfd);

/** Size of the buffer for packet_capture_device() */
#define PACKET_CAPTURE_DEVICE_LEN 17

/** Get the name of the TUN device, empty if there is none */
void packet_capture_device(char out[PACKET_CAPTURE_DEVICE_LEN]);

/** Count a plaintext IP packet and, if recording, store its headers */
void packet_capture_packet(const uint8_t *data, size_t len, bool inbound);

/** Perform an action and return the current counters */
void packet_capture_sample(int action, int64_t out[PACKET_CAPTURE_VALUES]);

/** Number of leading bytes that are IP/TCP/UDP/ICMP headers, never payload */
size_t packet_capture_header_len(const uint8_t *data, size_t len);

/** Recorded packets as a pcap file (LINKTYPE_RAW), allocated with malloc() */
uint8_t *packet_capture_pcap(size_t *len);

#endif /** PACKET_CAPTURE_H_ */
