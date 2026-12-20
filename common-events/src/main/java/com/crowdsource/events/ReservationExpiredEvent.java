package com.crowdsource.events;

import java.time.Instant;
import java.util.UUID;

/** event-service -> registration-service. The seat lock TTL elapsed and the stock was restored. */
public record ReservationExpiredEvent(UUID messageId, UUID bookingId, UUID seatLockId, Instant occurredAt) {
}
