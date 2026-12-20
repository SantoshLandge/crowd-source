package com.crowdsource.eventservice.repository;

import com.crowdsource.eventservice.entity.SeatReservation;
import com.crowdsource.eventservice.entity.type.ReservationStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface SeatReservationRepository extends JpaRepository<SeatReservation, UUID> {

    Optional<SeatReservation> findByRegistrationId(UUID registrationId);

    // Used by the @Scheduled sweeper to find expired holds (Step 30)
    List<SeatReservation> findAllByStatusAndExpiresAtBefore(ReservationStatus status, Instant now);
}

