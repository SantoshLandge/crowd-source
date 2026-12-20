package com.crowdsource.eventservice.controller;

import java.util.UUID;

import com.crowdsource.eventservice.dto.*;
import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventType;
import com.crowdsource.eventservice.service.EventService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.net.URI;

/**
 * Reached through the gateway as /api/v1/event/** (StripPrefix=1).
 * The {id}/capacity/** endpoints are internal: the gateway denies them for external callers and only
 * registration-service calls them (forwarding the caller's signed identity headers).
 */
@RestController
@RequestMapping("/v1/event")
@RequiredArgsConstructor
public class EventController {

    private static final String ORGANIZER_OR_ADMIN = "hasAnyRole('ORGANIZER','ADMIN')";

    private final EventService service;

    // ---- read ----------------------------------------------------------------

    @GetMapping
    @PreAuthorize("hasAuthority('read:event')")
    public Page<EventCardResponse> listLive(
            @RequestParam(required = false) EventCategory category,
            @RequestParam(required = false) EventType eventType,
            @RequestParam(required = false) String city,
            @PageableDefault(size = 20, sort = "eventDate", direction = Sort.Direction.ASC) Pageable pageable) {
        return service.listLiveEvents(category, eventType, city, pageable);
    }

    @GetMapping("/mine")
    public Page<EventCardResponse> mine(
            @AuthenticationPrincipal String userId,
            @PageableDefault(size = 20, sort = "eventDate", direction = Sort.Direction.ASC) Pageable pageable) {
        return service.listMyEvents(userId, pageable);
    }

    @GetMapping("/{id}")
    @PreAuthorize("hasAuthority('read:event')")
    public EventDetailResponse get(@PathVariable UUID id) {
        return service.getEvent(id);
    }


    // ---- organizer / admin -----------------------------------------------------

    @PostMapping
    @PreAuthorize("hasAuthority('create:event')")
    public ResponseEntity<EventDetailResponse> create(@AuthenticationPrincipal String userId, @Valid @RequestBody CreateEvent request) {
        EventDetailResponse created = service.createEvent(userId, request);
        URI location = ServletUriComponentsBuilder.fromCurrentRequest()
                .path("/{id}").buildAndExpand(created.id()).toUri();
        return ResponseEntity.created(location).body(created);
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasAuthority('update:event')")
    public EventDetailResponse update(@PathVariable UUID id, @Valid @RequestBody CreateEvent request) {
        return service.updateEvent(id, request);
    }

    @PostMapping("/{id}/submit")
    @PreAuthorize("hasAuthority('update:event')")
    public ResponseEntity<?> submit(@PathVariable UUID id) {
        service.submit(id);
        return ResponseEntity.accepted().build();
    }

    @PostMapping("/{id}/approve")
    @PreAuthorize("hasRole('ADMIN')")
    public EventDetailResponse approve(@PathVariable UUID id, @Valid @RequestBody EventReviewRequest request) {
        return service.submitReview(id, request);
    }

    @PostMapping("/{id}/publish")
    public EventDetailResponse publish(@PathVariable UUID id) {
        return service.publish(id);
    }

    @PostMapping("/{id}/cancel")
    public EventDetailResponse cancel(@PathVariable UUID id) {
        return service.cancel(id);
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> delete(@PathVariable UUID id) {
        service.delete(id);
        return ResponseEntity.noContent().build();
    }

    // ---- internal capacity API ---------------------------------------------------

    @GetMapping("/{id}/capacity")
    public ResponseEntity<Integer> capacity(@PathVariable UUID id) {
        return ResponseEntity.ok(service.availableCapacity(id));
    }

    @PostMapping("/{id}/capacity/reserve")
    public ResponseEntity<Void> reserve(@PathVariable UUID id, @RequestParam int quantity) {
        requirePositive(quantity);
        service.reserveCapacity(id, quantity);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/{id}/capacity/release")
    public ResponseEntity<Void> release(@PathVariable UUID id, @RequestParam int quantity) {
        requirePositive(quantity);
        service.releaseCapacity(id, quantity);
        return ResponseEntity.ok().build();
    }

    private void requirePositive(int quantity) {
        if (quantity < 1) {
            throw new IllegalArgumentException("quantity must be >= 1");
        }
    }
}
