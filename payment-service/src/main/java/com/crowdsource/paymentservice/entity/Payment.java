package com.crowdsource.paymentservice.entity;

import jakarta.persistence.*;
import lombok.Data;
import org.hibernate.annotations.UuidGenerator;

import java.math.BigDecimal;
import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Data
@Table(name = "payments")
public class Payment {
    @Id
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @Column(nullable = false)
    private UUID registrationId;

    @Column(nullable = false)
    private UUID lockId;

    @Column(nullable = false)
    private BigDecimal amount;

    @Column(nullable = false)
    private String status; // PENDING, SUCCESS, FAILED, REFUNDED

    private String gatewayOrderId;    // e.g. "ORD-<uuid>" sent to Cashfree
    private String paymentSessionId;  // returned by Cashfree for frontend checkout
    private String transactionId;     // cf_payment_id from webhook
    private LocalDateTime paymentDate;
}