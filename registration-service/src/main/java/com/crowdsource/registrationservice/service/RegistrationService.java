package com.crowdsource.registrationservice.service;

import java.util.UUID;
import com.crowdsource.registrationservice.client.EventClient;
import com.crowdsource.registrationservice.client.PaymentClient;
import com.crowdsource.registrationservice.dto.EventView;
import com.crowdsource.registrationservice.dto.PaymentResult;
import com.crowdsource.registrationservice.dto.RegistrationRequest;
import com.crowdsource.registrationservice.dto.RegistrationResponse;
import com.crowdsource.registrationservice.entity.Registration;
import com.crowdsource.registrationservice.entity.RegistrationStatus;
import com.crowdsource.registrationservice.exception.RegistrationConflictException;
import com.crowdsource.registrationservice.exception.RegistrationNotFoundException;
import com.crowdsource.registrationservice.repository.RegistrationRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.util.List;

/**
 * Registration saga: verify event -> reserve seats (atomic) -> charge -> CONFIRMED.
 * Any failure after the reservation releases the seats again and marks the registration FAILED.
 * Deliberately not @Transactional: remote calls must not run inside a DB transaction, and each state change
 * has to be committed immediately so a failed attempt is still recorded.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RegistrationService {

    private final RegistrationRepository repository;
    private final EventClient eventClient;
    private final PaymentClient paymentClient;

    public RegistrationResponse register(RegistrationRequest request) {
        UUID userId = currentUserId();
        int quantity = request.quantity();
        log.info("SAGA START | userId={} eventId={} qty={}", userId, request.eventId(), quantity);

        log.info("SAGA STEP 1: Fetching event details from event-service | eventId={}", request.eventId());
        EventView event = eventClient.getEvent(request.eventId());
        log.info("SAGA STEP 1 OK | eventId={} status={} ticketPrice={}", event.id(), event.status(), event.ticketPrice());

        if (!"LIVE".equals(event.status())) {
            log.warn("SAGA ABORT: Event is not LIVE | eventId={} status={}", event.id(), event.status());
            throw new RegistrationConflictException("Event is not open for registration");
        }
        BigDecimal total = BigDecimal.valueOf(event.ticketPrice()).multiply(BigDecimal.valueOf(quantity));

        Registration registration = repository.save(Registration.builder()
                .userId(userId)
                .eventId(event.id())
                .quantity(quantity)
                .totalAmount(total)
                .status(RegistrationStatus.PENDING_RESERVATION)
                .build());

        log.info("SAGA STEP 2: Created PENDING_RESERVATION | registrationId={} totalAmount={}", registration.getId(), total);
        // Step 3: Reserve seats & capture lockId
        UUID lockId;
        try {
            log.info("SAGA STEP 3: Calling event-service to reserve seats | registrationId={} eventId={} qty={}",
                    registration.getId(), event.id(), quantity);
            lockId = eventClient.reserve(event.id(), registration.getId(), quantity);
            log.info("SAGA STEP 3 OK: Seats reserved | registrationId={} lockId={}", registration.getId(), lockId);
        } catch (RuntimeException e) {
            log.error("SAGA STEP 3 FAILED: Seat reservation failed | registrationId={} error={}",
                    registration.getId(), e.getMessage());
            markFailed(registration);
            throw e;
        }

        if (total.signum() > 0) {
            // Step 11: Update booking to AWAITING_PAYMENT before calling payment-service
            registration.setStatus(RegistrationStatus.AWAITING_PAYMENT);
            repository.save(registration);
            log.info("SAGA STEP 4: Updated status to AWAITING_PAYMENT | registrationId={}", registration.getId());

            // Step 12: Create Payment Intent (sends registrationId + lockId + amount)
            PaymentClient.PaymentIntentResponse intent;
            try {
                log.info("SAGA STEP 5: Calling payment-service POST /internal/payments/intent | registrationId={} lockId={} amount={}",
                        registration.getId(), lockId, total);
                intent = paymentClient.createIntent(registration.getId(), lockId, total);
                log.info("SAGA STEP 5 OK: Payment intent created | registrationId={} paymentId={}",
                        registration.getId(), intent != null ? intent.paymentId() : "null");
            } catch (RuntimeException e) {
                log.error("SAGA STEP 5 FAILED: payment-service error, starting compensation | registrationId={} error={}",
                        registration.getId(), e.getMessage());
                compensate(registration);
                throw e;
            }

            if (intent != null && intent.paymentId() != null) {
                registration.setPaymentId(intent.paymentId());
                repository.save(registration);
            }

            // Return bookingId + clientSecret; Kafka listener will mark CONFIRMED later when webhook arrives
            return RegistrationResponse.from(registration); // Add clientSecret field to RegistrationResponse if needed
        }

        // Free event: confirm immediately
        registration.setStatus(RegistrationStatus.CONFIRMED);
        Registration saved = repository.save(registration);
        log.info("SAGA COMPLETE (Free Event): Registration {} CONFIRMED | userId={} eventId={} qty={}",
                saved.getId(), userId, event.id(), quantity);
        return RegistrationResponse.from(saved);
    }

    public List<RegistrationResponse> myRegistrations(UUID userId) {
        return repository.findByUserIdOrderByCreatedAtDesc(userId).stream()
                .map(RegistrationResponse::from).toList();
    }

    public RegistrationResponse get(UUID id) {
        return RegistrationResponse.from(findAccessible(id));
    }

    public RegistrationResponse cancel(UUID id) {
        Registration registration = findAccessible(id);
        log.info("CANCEL START | registrationId={} currentStatus={} paymentId={}",
                id, registration.getStatus(), registration.getPaymentId());

        if (registration.getStatus() != RegistrationStatus.CONFIRMED) {
            log.warn("CANCEL REJECTED: status is {} (must be CONFIRMED) | registrationId={}",
                    registration.getStatus(), id);
            throw new RegistrationConflictException("Only CONFIRMED registrations can be cancelled");
        }
        if (registration.getPaymentId() != null) {
            log.info("CANCEL STEP 1: Refunding payment {} | registrationId={}", registration.getPaymentId(), id);
            paymentClient.refund(registration.getPaymentId());
            log.info("CANCEL STEP 1 OK: Refund succeeded | paymentId={}", registration.getPaymentId());
        }
        log.info("CANCEL STEP 2: Releasing {} seats for event {} | registrationId={}",
                registration.getQuantity(), registration.getEventId(), id);
        eventClient.release(registration.getEventId(), registration.getQuantity());
        registration.setStatus(RegistrationStatus.CANCELLED);
        Registration saved = repository.save(registration);
        log.info("CANCEL COMPLETE | registrationId={} status=CANCELLED", id);
        return RegistrationResponse.from(saved);
    }

    // ---------------------------------------------------------------- helpers

    private void compensate(Registration registration) {
        log.warn("COMPENSATION START: Releasing {} seats of event {} | registrationId={}",
                registration.getQuantity(), registration.getEventId(), registration.getId());
        try {
            eventClient.release(registration.getEventId(), registration.getQuantity());
            log.info("COMPENSATION OK: Released seats | registrationId={}", registration.getId());
        } catch (RuntimeException e) {
            log.error("MANUAL ACTION NEEDED: could not release {} seats of event {} for registration {}",
                    registration.getQuantity(), registration.getEventId(), registration.getId(), e);
        }
        markFailed(registration);
    }

    private void markFailed(Registration registration) {
        registration.setStatus(RegistrationStatus.FAILED);
        repository.save(registration);
        log.info("Marked registration {} as FAILED", registration.getId());
    }

    /** Owner or admin; everybody else gets a 404 so ids cannot be probed. */
    private Registration findAccessible(UUID id) {
        Registration registration = repository.findById(id)
                .orElseThrow(() -> new RegistrationNotFoundException("Registration " + id + " not found"));
        if (!registration.getUserId().equals(currentUserId()) && !isAdmin()) {
            log.warn("Access denied for registration {} by user {}", id, currentUserId());
            throw new RegistrationNotFoundException("Registration " + id + " not found");
        }
        return registration;
    }

    private Authentication auth() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            throw new AccessDeniedException("Authentication required");
        }
        return auth;
    }

    private UUID currentUserId() {
        try {
            return UUID.fromString(auth().getName());
        } catch (IllegalArgumentException e) {
            throw new AccessDeniedException("Invalid user identity");
        }
    }

    private boolean isAdmin() {
        return auth().getAuthorities().stream().anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()));
    }
}
