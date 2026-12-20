package com.crowdsource.eventservice.service;

import com.crowdsource.eventservice.dto.CreateEvent;
import com.crowdsource.eventservice.dto.EventCardResponse;
import com.crowdsource.eventservice.dto.EventDetailResponse;
import com.crowdsource.eventservice.dto.EventReviewRequest;
import com.crowdsource.eventservice.entity.Event;
import com.crowdsource.eventservice.entity.EventDetails;
import com.crowdsource.eventservice.entity.EventLocation;
import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventStatus;
import com.crowdsource.eventservice.entity.type.EventType;
import com.crowdsource.eventservice.exception.EventNotFoundException;
import com.crowdsource.eventservice.exception.InsufficientCapacityException;
import com.crowdsource.eventservice.exception.InvalidEventStateException;
import com.crowdsource.eventservice.repository.EventDetailsRepository;
import com.crowdsource.eventservice.repository.EventRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * Event lifecycle: DRAFT -> (organizer submits) PENDING -> (admin approves) LIVE; CANCELLED from any state.
 * Method-level role checks live on the controller; resource-level checks (ownership) live here.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EventService {

    private final EventRepository eventRepository;
    private final EventDetailsRepository eventDetailsRepository;

    // ------------------------------------------------------------------ queries
    @Transactional(readOnly = true)
    public Page<EventCardResponse> listLiveEvents(EventCategory category, EventType eventType, String city, Pageable pageable) {
        return eventRepository.browseEvents(EventStatus.LIVE, category, eventType, EventLocation.toStorage(city), pageable);
    }

    @Transactional(readOnly = true)
    public Page<EventCardResponse> listMyEvents(String userId, Pageable pageable) {
        return eventRepository.findCardByOrganizerId(UUID.fromString(userId), pageable);
    }

    /** LIVE events are visible to everybody; other states only to the owner and admins (404 otherwise). */
    @Transactional(readOnly = true)
    public EventDetailResponse getEvent(UUID id) {
        EventDetails details = findDetailsWithEvent(id);
        Event event = details.getEvent();
        if (event.getStatus() != EventStatus.LIVE) {
            throw new EventNotFoundException("Event " + id + " not found");
        }
        return EventDetailResponse.from(event, details);
    }

    private EventDetails findDetailsWithEvent(UUID id) {
        return eventDetailsRepository.findWithEventByEventId(id)
                .orElseThrow(() -> new EventNotFoundException("Event " + id + " not found"));
    }

    // ------------------------------------------------------------------ commands

    @Transactional
    public EventDetailResponse createEvent(String userId, CreateEvent req) {
        EventType type = req.resolvedEventType();

        Event event = Event.builder()
                .title(req.title().trim())
                .category(req.category())
                .eventDate(req.eventDate())
                .endDate(req.endDate())
                .bannerImageUrl(req.bannerImageUrl())
                .eventType(type)
                .location(buildLocation(req, type))
                .onlinePlatform(type == EventType.ONLINE ? req.onlinePlatform().trim() : null)
                .totalCapacity(req.totalCapacity())
                .availableCapacity(req.totalCapacity())
                .ticketPrice(req.ticketPrice())
                .status(EventStatus.DRAFT)
                .organizerId(UUID.fromString(userId))
                .build();

        event = eventRepository.save(event);

        EventDetails details = EventDetails.builder()
                .event(event)
                .description(req.description())
                .meetingUrl(type == EventType.ONLINE ? req.meetingUrl().trim() : null)
                .accessInstructions(type == EventType.ONLINE ? req.accessInstructions() : null)
                .build();

        details = eventDetailsRepository.save(details);

        log.info("Event {} created by user {}", event.getId(), event.getOrganizerId());
        return EventDetailResponse.from(event, details);
    }

    private EventLocation buildLocation(CreateEvent req, EventType type) {
        if (type != EventType.PHYSICAL) {
            return null;
        }
        return EventLocation.builder()
                .venueName(req.venueName().trim())
                .city(EventLocation.toStorage(req.city()))
                .state(req.state())
                .addressLine(req.addressLine().trim())
                .postalCode(req.postalCode())
                .latitude(req.latitude())
                .longitude(req.longitude())
                .build();
    }

    @Transactional
    public EventDetailResponse updateEvent(UUID id, CreateEvent req) {
        EventDetails details = findDetailsWithEvent(id);
        Event event = details.getEvent();

        if (event.getStatus() != EventStatus.DRAFT) {
            throw new InvalidEventStateException("Only DRAFT events can be edited (current: " + event.getStatus() + ")");
        }

        EventType type = req.resolvedEventType();

        event.setTitle(req.title().trim());
        event.setCategory(req.category());
        event.setEventDate(req.eventDate());
        event.setBannerImageUrl(req.bannerImageUrl());
        event.setEventType(type);
        event.setLocation(buildLocation(req, type));
        event.setOnlinePlatform(type == EventType.ONLINE ? req.onlinePlatform().trim() : null);
        event.setTotalCapacity(req.totalCapacity());
        event.setAvailableCapacity(req.totalCapacity());
        event.setTicketPrice(req.ticketPrice());

        details.setDescription(req.description());
        details.setMeetingUrl(type == EventType.ONLINE ? req.meetingUrl().trim() : null);
        details.setAccessInstructions(type == EventType.ONLINE ? req.accessInstructions() : null);

        eventRepository.save(event);
        eventDetailsRepository.save(details);

        return EventDetailResponse.from(event, details);
    }

    @Transactional
    public void submit(UUID id) {
        Event event = findManageable(id);
        requireStatus(event, EventStatus.DRAFT, "submitted");
        event.setStatus(EventStatus.PENDING);
        eventRepository.save(event);
    }

    @Transactional
    public EventDetailResponse submitReview(UUID id, EventReviewRequest request) {
        EventStatus status = request.resolvedStatus();
        EventDetails details = findDetailsWithEvent(id);
        Event event = details.getEvent();
        transitionTo(event, status);
        if (status == EventStatus.APPROVED)
            return EventDetailResponse.from(eventRepository.save(event), details);

        details.setRejectionReason(request.reason());
        return EventDetailResponse.from(eventRepository.save(event), eventDetailsRepository.save(details));
    }

    private void transitionTo(Event event, EventStatus target) {
        if (!event.getStatus().canTransitionTo(target)) {
            throw new InvalidEventStateException(
                    "Cannot transition event from " + event.getStatus() + " to " + target
            );
        }
        event.setStatus(target);
    }

    /**
     * Organizer starts ticket sales by moving APPROVED -> LIVE.
     */
    @Transactional
    public EventDetailResponse publish(UUID id) {
        EventDetails details = findDetailsWithEvent(id);
        Event event = details.getEvent();
        if (!event.getEventDate().isAfter(LocalDateTime.now())) {
            throw new InvalidEventStateException("Cannot publish an event whose eventDate is in the past");
        }
        transitionTo(event, EventStatus.LIVE);
        log.info("Event {} is now LIVE and open for ticket sales", event.getId());
        return EventDetailResponse.from(eventRepository.save(event), details);
    }

    @Transactional
    public EventDetailResponse cancel(UUID id) {
        EventDetails details = findDetailsWithEvent(id);
        Event event = details.getEvent();
        if (event.getStatus() == EventStatus.CANCELLED) {
            throw new InvalidEventStateException("Event is already cancelled");
        }
        event.setStatus(EventStatus.CANCELLED);
        return EventDetailResponse.from(eventRepository.save(event), details);
    }

    @Transactional
    public void delete(UUID id) {
        Event event = eventRepository.getReferenceById(id);
        if (event.getStatus() != EventStatus.DRAFT) {
            throw new InvalidEventStateException("Only DRAFT events can be deleted; cancel the event instead");
        }
        eventDetailsRepository.deleteById(id);
        eventRepository.delete(event);
    }

    // ------------------------------------------------------------------ capacity (internal, called by registration-service)

    @Transactional(readOnly = true)
    public int availableCapacity(UUID id) {
        return find(id).getAvailableCapacity();
    }

    @Transactional
    public void reserveCapacity(UUID id, int quantity) {
        find(id);
        if (eventRepository.decrementAvailableSeats(id, quantity) == 0) {
            throw new InsufficientCapacityException("Not enough capacity (or event is not open for registration)");
        }
        log.info("Reserved {} seats for event {}", quantity, id);
    }

    @Transactional
    public void releaseCapacity(UUID id, int quantity) {
        find(id);
        if (eventRepository.incrementAvailableSeats(id, quantity) == 0) {
            throw new InvalidEventStateException("Cannot release " + quantity + " seats: would exceed total capacity");
        }
        log.info("Released {} seats for event {}", quantity, id);
    }

    // ------------------------------------------------------------------ helpers

    private Event find(UUID id) {
        return eventRepository.findById(id)
                .orElseThrow(() -> new EventNotFoundException("Event " + id + " not found"));
    }

    private Event findManageable(UUID id) {
        Event event = find(id);
        if (!canManage(event)) {
            throw new AccessDeniedException("You do not own this event");
        }
        return event;
    }

    private boolean canManage(Event event) {
        return isAdmin() || event.getOrganizerId().equals(currentUserId());
    }

    private void requireStatus(Event event, EventStatus expected, String action) {
        if (event.getStatus() != expected) {
            throw new InvalidEventStateException("Event can only be " + action + " from status " + expected
                    + " (current: " + event.getStatus() + ")");
        }
    }

    private Authentication auth() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) {
            throw new AccessDeniedException("Authentication required");
        }
        return auth;
    }

    /**
     * The principal is the user id (String) provided by the signed gateway headers.
     */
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
