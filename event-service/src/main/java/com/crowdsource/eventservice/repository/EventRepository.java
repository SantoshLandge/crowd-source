package com.crowdsource.eventservice.repository;

import java.util.UUID;

import com.crowdsource.eventservice.dto.EventCardResponse;
import com.crowdsource.eventservice.entity.Event;
import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventStatus;
import com.crowdsource.eventservice.entity.type.EventType;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Repository
public interface EventRepository extends JpaRepository<Event, UUID> {

    @Query("""
        SELECT new com.crowdsource.eventservice.dto.EventCardResponse(
            e.id, e.title, e.category, e.eventDate, e.endDate,
            e.bannerImageUrl, e.eventType,
            e.location.venueName, e.location.city, e.onlinePlatform,
            e.ticketPrice, e.availableCapacity, e.status)
        FROM Event e
        WHERE e.status = :status
          AND (:category IS NULL OR e.category = :category)
          AND (:eventType IS NULL OR e.eventType = :eventType)
          AND (:city IS NULL OR e.location.city = :city)
    """)
    Page<EventCardResponse> browseEvents(
            @Param("status") EventStatus status,
            @Param("category") EventCategory category,
            @Param("eventType") EventType eventType,
            @Param("city") String city,
            Pageable pageable);

    @Query("""
        SELECT new com.crowdsource.eventservice.dto.EventCardResponse(
            e.id, e.title, e.category, e.eventDate, e.endDate,
            e.bannerImageUrl, e.eventType,
            e.location.venueName, e.location.city, e.onlinePlatform,
            e.ticketPrice, e.availableCapacity, e.status)
        FROM Event e
        WHERE e.organizerId = :organizerId
    """)
    Page<EventCardResponse> findCardByOrganizerId(@Param("organizerId") UUID organizerId, Pageable pageable);

    List<Event> findByStatusOrderByEventDateAsc(EventStatus status);

    List<Event> findByOrganizerIdOrderByEventDateAsc(UUID organizerId);

    /** Atomic decrement; returns 0 when there is not enough capacity (no overselling under concurrency). */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Transactional
    @Query("UPDATE Event e SET e.availableCapacity = e.availableCapacity - :quantity " +
            "WHERE e.id = :eventId AND e.status = com.crowdsource.eventservice.entity.type.EventStatus.LIVE " +
            "AND e.availableCapacity >= :quantity")
    int decrementAvailableSeats(@Param("eventId") UUID eventId, @Param("quantity") int quantity);

    /** Atomic increment, never beyond the total capacity. Returns 0 if that would exceed it. */
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Transactional
    @Query("UPDATE Event e SET e.availableCapacity = e.availableCapacity + :quantity " +
            "WHERE e.id = :eventId AND e.availableCapacity + :quantity <= e.totalCapacity")
    int incrementAvailableSeats(@Param("eventId") UUID eventId, @Param("quantity") int quantity);
}
