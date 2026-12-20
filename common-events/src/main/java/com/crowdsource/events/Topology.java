package com.crowdsource.events;

import java.util.List;

/**
 * Kafka topics shared by every service (one topic per event type). Messages are keyed by bookingId, so all events of one
 * booking on the same topic are ordered; handlers are idempotent state machines because ordering ACROSS topics is not
 * guaranteed. Failed messages end up on "<topic>.DLT".
 */
public final class Topology {

    public static final String PAYMENT_SUCCEEDED = "payment.succeeded";
    public static final String PAYMENT_FAILED = "payment.failed";
    public static final String RESERVATION_EXPIRED = "reservation.expired";
    public static final String REFUND_REQUIRED = "refund.required";
    public static final String BOOKING_CANCELLED = "booking.cancelled";

    public static final List<String> TOPICS = List.of(
            PAYMENT_SUCCEEDED, PAYMENT_FAILED, RESERVATION_EXPIRED, REFUND_REQUIRED, BOOKING_CANCELLED);

    /** Reasons carried by {@link RefundRequestedEvent}. */
    public static final String REASON_LATE_PAYMENT = "LATE_PAYMENT";
    public static final String REASON_SEAT_UNAVAILABLE = "SEAT_UNAVAILABLE";
    public static final String REASON_USER_CANCELLED = "USER_CANCELLED";

    private Topology() {
    }
}
