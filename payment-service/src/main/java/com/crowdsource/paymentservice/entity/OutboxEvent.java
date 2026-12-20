package com.crowdsource.paymentservice.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.UUID;

@Entity
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Table(name = "outbox_events")
public class OutboxEvent {
    @Id
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @Column(nullable = false)
    private String topic;      // payment.succeeded / payment.failed

    @Column(nullable = false)
    private String eventKey;   // registrationId as string

    @Column(nullable = false, columnDefinition = "TEXT")
    private String payload;    // JSON of PaymentEvent

    @Column(nullable = false)
    private String status;     // PENDING, PUBLISHED

    @Column(nullable = false)
    private Instant createdAt;
}
