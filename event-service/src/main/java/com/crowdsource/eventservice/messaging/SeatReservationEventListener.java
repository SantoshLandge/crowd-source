package com.crowdsource.eventservice.messaging;

import com.crowdsource.eventservice.entity.SeatReservation;
import com.crowdsource.eventservice.entity.type.ReservationStatus;
import com.crowdsource.eventservice.exception.ReservationExpiredException;
import com.crowdsource.eventservice.repository.SeatReservationRepository;
import com.crowdsource.eventservice.service.SeatReservationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class SeatReservationEventListener {

    private final SeatReservationService reservationService;
    private final SeatReservationRepository reservationRepository;

    // Event DTOs (match the payload published by payment-service)
    public record PaymentEvent(UUID paymentId, UUID registrationId, UUID lockId) {}

    // Phase C (Step 25): Payment succeeded -> Confirm seat deduction
    @KafkaListener(topics = "payment.succeeded", groupId = "event-service-group")
    public void onPaymentSucceeded(PaymentEvent event) {
        UUID lockId = resolveLockId(event);
        try {
            reservationService.confirmReservation(lockId);
            log.info("Confirmed seat lock {} for registration {}", lockId, event.registrationId());
        } catch (ReservationExpiredException e) {
            // Late webhook arrived after 10-min expiry (Steps 33-36):
            // registration-service also consumes payment.succeeded, sees booking EXPIRED,
            // and triggers RefundRequestedEvent.
            log.warn("Late payment received for expired lock {} (registration {})", lockId, event.registrationId());
        }
    }

    // Phase D (Step 29): Payment failed -> Immediately release held seats
    @KafkaListener(topics = "payment.failed", groupId = "event-service-group")
    public void onPaymentFailed(PaymentEvent event) {
        UUID lockId = resolveLockId(event);
        reservationService.releaseSeats(lockId);
        log.info("Released seat lock {} due to payment failure", lockId);
    }

    private UUID resolveLockId(PaymentEvent event) {
        if (event.lockId() != null) {
            return event.lockId();
        }
        return reservationRepository.findByRegistrationId(event.registrationId())
                .map(SeatReservation::getLockId)
                .orElseThrow(() -> new IllegalStateException("No reservation found for " + event.registrationId()));
    }
}

