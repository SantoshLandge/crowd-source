package com.crowdsource.eventservice.entity;

import com.crowdsource.eventservice.entity.type.EventCategory;
import com.crowdsource.eventservice.entity.type.EventStatus;
import com.crowdsource.eventservice.entity.type.EventType;
import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.UuidGenerator;
import org.springframework.data.annotation.CreatedBy;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedBy;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.jpa.domain.support.AuditingEntityListener;

import java.time.LocalDateTime;
import java.util.Objects;
import java.util.UUID;

@Entity
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
@EntityListeners(AuditingEntityListener.class)
@Table(
        name = "events",
        uniqueConstraints = @UniqueConstraint(
                name = "uq_events_organizer_title",
                columnNames = {"organizer_id", "title"}
        ),
        indexes = {
                @Index(name = "idx_events_status_event_date", columnList = "status, event_date"),
                @Index(name = "idx_events_status_city_date",  columnList = "status, city, event_date"),
                @Index(name = "idx_events_category_status",   columnList = "category, status"),
                @Index(name = "idx_events_organizer_date",    columnList = "organizer_id, event_date")
        }
)
public class Event {

    @Id
    @UuidGenerator(style = UuidGenerator.Style.VERSION_7)
    @Column(updatable = false, nullable = false)
    private UUID id;

    @Column(nullable = false, length = 150)
    private String title;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 50)
    private EventCategory category;

    @Column(name = "event_date")
    private LocalDateTime eventDate;

    @Column(name = "end_date")
    private LocalDateTime endDate;

    @Column(length = 512)
    private String bannerImageUrl;

    @Builder.Default
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private EventType eventType = EventType.PHYSICAL;

    @Embedded
    private EventLocation location;

    @Column(length = 50)
    private String onlinePlatform;

    private Integer totalCapacity;

    @Column(name = "ticket_price")
    private Integer ticketPrice;

    @Builder.Default
    @Column(name = "available_capacity", nullable = false)
    private Integer availableCapacity = 0;

    @Builder.Default
    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private EventStatus status = EventStatus.DRAFT;

    @Column(nullable = false, updatable = false)
    private UUID organizerId;

    @Version
    private Integer version;

    @CreatedBy
    @Column(updatable = false)
    private String createdBy;

    @CreatedDate
    @Column(updatable = false)
    private LocalDateTime createdAt;

    @LastModifiedBy
    private String lastModifiedBy;

    @LastModifiedDate
    private LocalDateTime lastModifiedAt;

    @PrePersist
    @PreUpdate
    private void normalizeFields() {
        if (location == null) return;
        String raw = location.getCity();
        if (raw == null) return;
        String stored = EventLocation.toStorage(raw);
        if (!Objects.equals(raw, stored)) {
            location.setCity(stored);
        }
    }
}