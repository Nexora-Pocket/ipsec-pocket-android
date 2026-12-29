/*
 * Heartbeat for IPsec Pocket: decides when to ask the gateway for a sign of
 * life and when to consider the connection lost.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 */

#ifndef HEARTBEAT_H_
#define HEARTBEAT_H_

#include <stdbool.h>

/** Seconds between two calls of heartbeat_tick() */
#define HEARTBEAT_TICK 2

/** Seconds of silence after which the gateway is asked for a reply */
#define HEARTBEAT_PROBE 10

/** Seconds between further requests while there is no reply */
#define HEARTBEAT_REPEAT 4

/** Seconds of silence after which the connection is considered lost */
#define HEARTBEAT_LOST 20

/** What to do after a tick, can be combined */
typedef enum {
	HEARTBEAT_NOTHING = 0,
	/** the gateway was heard, or can't be asked */
	HEARTBEAT_ALIVE = (1<<0),
	/** ask the gateway for a reply */
	HEARTBEAT_SEND = (1<<1),
	/** the gateway has been silent for too long */
	HEARTBEAT_SILENT = (1<<2),
} heartbeat_action_t;

/**
 * Update the silence counter.
 *
 * Silence is counted in ticks, not by the clock, so the time a phone spends
 * asleep is never mistaken for a dead connection.
 *
 * @param silence	seconds of silence so far, updated
 * @param heard		TRUE if anything arrived from the gateway since the last tick
 * @param can_ask	FALSE if dead peer detection is disabled or unsupported
 * @return			combination of heartbeat_action_t
 */
static inline int heartbeat_tick(int *silence, bool heard, bool can_ask)
{
	int action = HEARTBEAT_NOTHING;

	if (heard || !can_ask)
	{
		*silence = 0;
		return HEARTBEAT_ALIVE;
	}
	if (*silence < HEARTBEAT_LOST + HEARTBEAT_REPEAT)
	{
		*silence += HEARTBEAT_TICK;
	}
	else
	{	/* keep cycling through the last interval so requests are repeated */
		*silence += HEARTBEAT_TICK - HEARTBEAT_REPEAT;
	}
	if (*silence >= HEARTBEAT_PROBE &&
		(*silence - HEARTBEAT_PROBE) % HEARTBEAT_REPEAT == 0)
	{
		action |= HEARTBEAT_SEND;
	}
	if (*silence >= HEARTBEAT_LOST)
	{
		action |= HEARTBEAT_SILENT;
	}
	return action;
}

#endif /** HEARTBEAT_H_ */
