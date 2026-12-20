package com.crowdsource.events;

import java.time.Instant;
import java.util.UUID;

/** registration-service -> event-service. A CONFIRMED booking was cancelled by the user; give the seats back. */
public record BookingCancelledEvent(UUID messageId, UUID bookingId, Instant occurredAt) {
}
