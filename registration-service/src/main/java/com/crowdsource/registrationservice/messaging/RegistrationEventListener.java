package com.crowdsource.registrationservice.messaging;

import com.crowdsource.events.RefundRequestedEvent;
import com.crowdsource.registrationservice.entity.Registration;
import com.crowdsource.registrationservice.entity.RegistrationStatus;
import com.crowdsource.registrationservice.repository.RegistrationRepository;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.util.UUID;

@Slf4j
@Component
public class RegistrationEventListener {

    private final RegistrationRepository registrationRepository;
    private final KafkaTemplate<String, Object> kafkaTemplate;

    public RegistrationEventListener(RegistrationRepository registrationRepository,
                                     KafkaTemplate<String, Object> kafkaTemplate) {
        this.registrationRepository = registrationRepository;
        this.kafkaTemplate = kafkaTemplate;
    }

    // Event DTOs matching the broker payloads
    public record PaymentEvent(UUID paymentId, UUID registrationId, UUID lockId, BigDecimal amount) {
    }

    public record ReservationExpiredEvent(UUID registrationId, UUID lockId) {
    }

    // PHASE C (Step 23) & PHASE D Late Webhook (Steps 33-36)
    @Transactional
    @KafkaListener(topics = "payment.succeeded", groupId = "registration-service-group")
    public void onPaymentSucceeded(PaymentEvent event) {

        log.info("KAFKA IN [payment.succeeded] | registrationId={} paymentId={} lockId={} amount={}",
                event.registrationId(), event.paymentId(), event.lockId(), event.amount());

        Registration registration = registrationRepository.findById(event.registrationId())
                .orElseThrow(() -> new IllegalStateException("Registration not found: " + event.registrationId()));

        // Idempotency guard: already confirmed
        if (registration.getStatus() == RegistrationStatus.CONFIRMED) {
            log.info("KAFKA SKIP [payment.succeeded]: Registration {} already CONFIRMED", registration.getId());
            return;
        }

        // Steps 33-36: Late Webhook (Paid AFTER 10-min expiry)
        if (registration.getStatus() == RegistrationStatus.EXPIRED) {
            log.warn("Late payment {} received for EXPIRED registration {}. Triggering automatic refund.",
                    event.paymentId(), registration.getId());

            registration.setPaymentId(event.paymentId());
            registrationRepository.save(registration);

            kafkaTemplate.send("payment.refund.requested", new RefundRequestedEvent(
                    registration.getId(),
                    event.paymentId(),
                    registration.getTotalAmount(),
                    "Seat lock expired before payment completed"
            ));
            log.info("KAFKA OUT [payment.refund.requested] | registrationId={} paymentId={}",
                    registration.getId(), event.paymentId());
            return;
        }

        // Step 23: Normal flow -> Update Booking to CONFIRMED
        if (registration.getStatus() == RegistrationStatus.AWAITING_PAYMENT) {
            registration.setPaymentId(event.paymentId());
            registration.setStatus(RegistrationStatus.CONFIRMED);
            registrationRepository.save(registration);
            log.info("Registration {} CONFIRMED with payment {}", registration.getId(), event.paymentId());
        } else {
            log.warn("KAFKA IGNORED [payment.succeeded]: Unexpected status {} for registration {}",
                    registration.getStatus(), registration.getId());
        }
    }

    // PHASE D (Step 28): Payment Declined -> Mark Booking CANCELLED
    @Transactional
    @KafkaListener(topics = "payment.failed", groupId = "registration-service-group")
    public void onPaymentFailed(PaymentEvent event) {
        log.info("KAFKA IN [payment.failed] | registrationId={} paymentId={} lockId={}",
                event.registrationId(), event.paymentId(), event.lockId());

        Registration registration = registrationRepository.findById(event.registrationId())
                .orElseThrow(() -> new IllegalStateException("Registration not found: " + event.registrationId()));

        if (registration.getStatus() == RegistrationStatus.AWAITING_PAYMENT) {
            registration.setStatus(RegistrationStatus.CANCELLED);
            registrationRepository.save(registration);
            log.info("Registration {} CANCELLED due to payment failure", registration.getId());
        } else {
            log.warn("KAFKA IGNORED [payment.failed]: Unexpected status {} for registration {}",
                    registration.getStatus(), registration.getId());
        }
    }

    // PHASE D (Step 32): 10-Min TTL Expired -> Mark Booking EXPIRED
    @Transactional
    @KafkaListener(topics = "reservation.expired", groupId = "registration-service-group")
    public void onReservationExpired(ReservationExpiredEvent event) {

        log.info("KAFKA IN [reservation.expired] | registrationId={} lockId={}",
                event.registrationId(), event.lockId());

        Registration registration = registrationRepository.findById(event.registrationId())
                .orElseThrow(() -> new IllegalStateException("Registration not found: " + event.registrationId()));

        if (registration.getStatus() == RegistrationStatus.AWAITING_PAYMENT) {
            registration.setStatus(RegistrationStatus.EXPIRED);
            registrationRepository.save(registration);
            log.info("Registration {} marked EXPIRED after 10-minute seat lock timeout", registration.getId());
        } else {
            log.info("KAFKA SKIP [reservation.expired]: Registration {} is already {} (not AWAITING_PAYMENT)",
                    registration.getId(), registration.getStatus());
        }
    }
}

