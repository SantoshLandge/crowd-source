package com.crowdsource.eventservice.controller;

import com.crowdsource.eventservice.service.SeatReservationService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@Slf4j
@RestController
@RequestMapping("/internal/events")
public class InternalSeatReservationController {

    private final SeatReservationService reservationService;

    public InternalSeatReservationController(SeatReservationService reservationService) {
        this.reservationService = reservationService;
    }

    public record ReserveRequest(UUID registrationId, int quantity) {}
    public record ReserveResponse(UUID lockId) {}

    @PostMapping("/{eventId}/reserve")
    public ResponseEntity<ReserveResponse> reserveSeats(@PathVariable UUID eventId,
                                                        @RequestBody ReserveRequest request) {
        log.info("INTERNAL IN [POST /internal/events/{}/reserve] | registrationId={} qty={}",
                eventId, request.registrationId(), request.quantity());
        UUID lockId = reservationService.reserveSeats(eventId, request.registrationId(), request.quantity());
        log.info("INTERNAL OUT [reserve OK] | eventId={} registrationId={} lockId={}",
                eventId, request.registrationId(), lockId);
        return ResponseEntity.ok(new ReserveResponse(lockId));
    }
}

