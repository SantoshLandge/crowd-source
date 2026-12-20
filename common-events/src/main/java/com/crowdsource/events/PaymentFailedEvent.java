package com.crowdsource.events;

import java.time.Instant;
import java.util.UUID;

/** payment-service -> registration-service, event-service. */
public record PaymentFailedEvent(UUID messageId, UUID bookingId, UUID paymentId, String reason, Instant occurredAt) {
}
