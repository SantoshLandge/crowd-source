package com.crowdsource.eventservice.Scheduler;

import com.crowdsource.eventservice.entity.SeatReservation;
import com.crowdsource.eventservice.entity.type.ReservationStatus;
import com.crowdsource.eventservice.messaging.SeatReservationEventListener;
import com.crowdsource.eventservice.repository.SeatReservationRepository;
import com.crowdsource.eventservice.service.SeatReservationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Slf4j
@Component
@RequiredArgsConstructor
public class ScheduledJob {

    private final SeatReservationService reservationService;
    private final SeatReservationRepository reservationRepository;
    private final KafkaTemplate<String, Object> kafkaTemplate;

    public record ReservationExpiredEvent(UUID registrationId, UUID lockId) {}

    // Phase D (Steps 30-31): Sweeper expires abandoned holds every 15 seconds
    @Scheduled(fixedDelay = 60_000)
    public void expireAbandonedReservations() {
        List<SeatReservation> expired = reservationRepository
                .findAllByStatusAndExpiresAtBefore(ReservationStatus.HELD, Instant.now());
        if (expired.isEmpty()) {
            return;
        }
        log.info("SWEEPER FOUND {} expired seat locks", expired.size());
        for (SeatReservation hold : expired) {
            reservationService.releaseSeats(hold.getLockId());
            kafkaTemplate.send("reservation.expired",
                    new ReservationExpiredEvent(hold.getRegistrationId(), hold.getLockId()));
            log.info("KAFKA OUT [reservation.expired] | registrationId={} lockId={}",
                    hold.getRegistrationId(), hold.getLockId());
        }
    }
}
