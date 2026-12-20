package com.crowdsource.eventservice.entity;

import com.crowdsource.eventservice.entity.type.ReservationStatus;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "seat_reservations")
public class SeatReservation {

    @Id
    private UUID lockId;

    @Column(nullable = false)
    private UUID eventId;

    @Column(nullable = false)
    private UUID registrationId;

    @Column(nullable = false)
    private int quantity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ReservationStatus status;

    @Column(nullable = false)
    private Instant expiresAt;

    public SeatReservation() {}

    public SeatReservation(UUID lockId, UUID eventId, UUID registrationId,
                           int quantity, ReservationStatus status, Instant expiresAt) {
        this.lockId = lockId;
        this.eventId = eventId;
        this.registrationId = registrationId;
        this.quantity = quantity;
        this.status = status;
        this.expiresAt = expiresAt;
    }

    // Getters and Setters
    public UUID getLockId() { return lockId; }
    public UUID getEventId() { return eventId; }
    public UUID getRegistrationId() { return registrationId; }
    public int getQuantity() { return quantity; }
    public ReservationStatus getStatus() { return status; }
    public void setStatus(ReservationStatus status) { this.status = status; }
    public Instant getExpiresAt() { return expiresAt; }
}

