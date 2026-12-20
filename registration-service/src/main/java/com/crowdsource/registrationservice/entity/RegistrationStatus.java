package com.crowdsource.registrationservice.entity;

public enum RegistrationStatus {
    PENDING_RESERVATION, // Step 4: Initial save before calling event-service
    FAILED,              // Step 9: 409 Sold Out from event-service
    AWAITING_PAYMENT,    // Step 11: Seats locked, waiting for client to finish Stripe/Razorpay checkout
    CONFIRMED,           // Step 23: PaymentSucceededEvent received in time
    CANCELLED,           // Step 28: PaymentFailedEvent received
    EXPIRED              // Step 32: ReservationExpiredEvent received after 10m TTL
}