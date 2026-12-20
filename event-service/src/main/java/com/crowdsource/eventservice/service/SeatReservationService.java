package com.crowdsource.eventservice.service;

import com.crowdsource.eventservice.entity.SeatReservation;
import com.crowdsource.eventservice.entity.type.ReservationStatus;
import com.crowdsource.eventservice.exception.ReservationExpiredException;
import com.crowdsource.eventservice.exception.SeatSoldOutException;
import com.crowdsource.eventservice.repository.EventRepository;
import com.crowdsource.eventservice.repository.SeatReservationRepository;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Slf4j
@Service
public class SeatReservationService {

    private final StringRedisTemplate redisTemplate;
    private final EventRepository eventRepository;
    private final SeatReservationRepository reservationRepository;

    public SeatReservationService(StringRedisTemplate redisTemplate,
                                  EventRepository eventRepository,
                                  SeatReservationRepository reservationRepository) {
        this.redisTemplate = redisTemplate;
        this.eventRepository = eventRepository;
        this.reservationRepository = reservationRepository;
    }

    // 1. PHASE A (Step 6): Hold seats for 10 minutes
    @Transactional
    public UUID reserveSeats(UUID eventId, UUID registrationId, int quantity) {
        log.info("RESERVE START | eventId={} registrationId={} qty={}", eventId, registrationId, quantity);
        // Atomically subtract from available_seats in event_db
        int updated = eventRepository.decrementAvailableSeats(eventId, quantity);
        if (updated == 0) {
            log.warn("RESERVE SOLD OUT | eventId={} registrationId={} qty={}", eventId, registrationId, quantity);
            throw new SeatSoldOutException("Not enough seats available"); // 409 Conflict
        }

        UUID lockId = UUID.randomUUID();
        Instant expiresAt = Instant.now().plus(Duration.ofMinutes(10));

        // Save the hold record in event_db so we never lose track of the quantity
        SeatReservation hold = new SeatReservation(
                lockId, eventId, registrationId, quantity, ReservationStatus.HELD, expiresAt
        );
        reservationRepository.save(hold);

        // Set fast TTL lock in Redis
        redisTemplate.opsForValue().set("seat:lock:" + lockId, "HELD", Duration.ofMinutes(10));

        log.info("RESERVE HELD | lockId={} eventId={} registrationId={} qty={} expiresAt={}",
                lockId, eventId, registrationId, quantity, expiresAt);
        return lockId;
    }

    // 2. PHASE C (Step 25): Payment succeeded -> Make deduction permanent
    @Transactional
    public void confirmReservation(UUID lockId) {
        // Atomically check & remove from Redis. If null, the 10 mins already expired!
        log.info("CONFIRM START | lockId={}", lockId);
        String lockState = redisTemplate.opsForValue().getAndDelete("seat:lock:" + lockId);
        if (lockState == null) {
            log.warn("CONFIRM FAILED (lock expired in Redis) | lockId={}", lockId);
            throw new ReservationExpiredException("Lock expired before payment arrived");
        }

        // Mark hold as CONFIRMED in event_db (available_seats stays decremented permanently)
        SeatReservation hold = reservationRepository.findById(lockId).orElseThrow();
        hold.setStatus(ReservationStatus.CONFIRMED);
        reservationRepository.save(hold);
        log.info("CONFIRM OK | lockId={} eventId={} registrationId={} status=CONFIRMED",
                lockId, hold.getEventId(), hold.getRegistrationId());
    }

    // 3. PHASE D (Steps 29 & 30): Payment failed OR 10-min TTL expired -> Restore seats!
    @Transactional
    public void releaseSeats(UUID lockId) {
        // Remove Redis lock if it still exists (e.g., when PaymentFailedEvent arrives early)
        log.info("RELEASE START | lockId={}", lockId);
        redisTemplate.delete("seat:lock:" + lockId);

        SeatReservation hold = reservationRepository.findById(lockId).orElseThrow();

        // Guard: Only restore seats if the hold hasn't already been CONFIRMED or RELEASED
        if (hold.getStatus() == ReservationStatus.HELD) {
            int restored = eventRepository.incrementAvailableSeats(hold.getEventId(), hold.getQuantity());
            hold.setStatus(ReservationStatus.RELEASED);
            reservationRepository.save(hold);
            log.info("RELEASE OK | lockId={} eventId={} qty={} restoredRows={} status=RELEASED",
                    lockId, hold.getEventId(), hold.getQuantity(), restored);
        } else {
            log.info("RELEASE SKIP | lockId={} already in status={}", lockId, hold.getStatus());
        }
    }
}

