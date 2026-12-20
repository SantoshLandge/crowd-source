package com.crowdsource.events;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.UUID;

/** payment-service -> registration-service, event-service. Emitted from the outbox after the webhook is verified. */
public record PaymentSucceededEvent(UUID messageId, UUID bookingId, UUID paymentId, String providerPaymentId,
                                    BigDecimal amount, String currency, Instant occurredAt) {
}
