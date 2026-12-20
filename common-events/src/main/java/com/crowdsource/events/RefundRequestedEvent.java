package com.crowdsource.events;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

/** registration-service / event-service -> payment-service (refund) and registration-service (seat unavailable). */
public record RefundRequestedEvent(UUID registrationId, UUID paymentId, BigDecimal amount, String reason) {
}
